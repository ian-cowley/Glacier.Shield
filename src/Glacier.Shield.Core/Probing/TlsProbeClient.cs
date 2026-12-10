namespace Glacier.Shield.Core.Probing;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Recommendations;
using Glacier.Shield.Core.Scanning;

/// <summary>
/// Strictly passive, read-only TLS endpoint inspector.
/// Uses <see cref="SslStream"/> to record negotiated protocol, cipher suite, trust status,
/// and leaf X.509 certificate metadata, plus a bounded RFC 8446 <c>ClientHello</c> probe
/// (max 4 records / 16,640 B) to observe TLS 1.3 hybrid PQC key-exchange group preferences.
/// </summary>
public static class TlsProbeClient
{
    private const int MaxTlsProbeRecords = 4;
    private const int MaxTlsProbeRecordPayloadBytes = 16_640;
    private const byte ContentTypeAlert = 0x15;
    private const byte ContentTypeHandshake = 0x16;
    private const byte HandshakeServerHello = 0x02;

    // RFC 8446 §4.1.3 HelloRetryRequest SHA-256("HelloRetryRequest") magic ServerRandom
    private static ReadOnlySpan<byte> HelloRetryRequestMagic =>
    [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
        0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
        0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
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

        string targetHost = !string.IsNullOrWhiteSpace(target.SniHost)
            ? target.SniHost.Trim()
            : (!string.IsNullOrWhiteSpace(opts.SniHostName)
                ? opts.SniHostName.Trim()
                : target.Host);

        try
        {
            // 1. Passive SslStream inspection (never sends application data; records trust errors honestly).
            SslProbeSnapshot primary;
            using (var stage1Cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                stage1Cts.CancelAfter(opts.Timeout);
                primary = await RunSslStreamInspectionAsync(
                    target,
                    targetHost,
                    SslProtocols.Tls13 | SslProtocols.Tls12,
                    stage1Cts.Token).ConfigureAwait(false);
            }

            // 2. Bounded RFC 8446 raw ClientHello hybrid KEX check (<= 4 records / 16,640 B).
            // Run with an independent timeout so transient Stage 2 failures never discard Stage 1 metadata.
            bool hybridObserved = false;
            string? observedGroup = null;
            string hybridNote;
            try
            {
                using var stage2Cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                stage2Cts.CancelAfter(opts.Timeout);
                (hybridObserved, observedGroup, hybridNote) = await ProbeTls13HybridKexAsync(
                    target,
                    targetHost,
                    stage2Cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException)
            {
                string stage2Err = ex is OperationCanceledException
                    ? $"timed out after {opts.Timeout.TotalSeconds:F1}s"
                    : ShieldDeclarations.SanitizeUntrustedSingleLine(ex.Message, 120);
                hybridNote = $"RFC 8446 hybrid KEX check did not complete ({stage2Err}); primary TLS certificate and cipher inspection succeeded.";
            }

            // 3. Optional explicit TLS 1.2 fallback check.
            bool? tls12Accepted = null;
            string? tls12Cipher = null;
            if (opts.CheckTls12Fallback)
            {
                try
                {
                    using var stage3Cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    stage3Cts.CancelAfter(opts.Timeout);
                    SslProbeSnapshot fallback = await RunSslStreamInspectionAsync(
                        target,
                        targetHost,
                        SslProtocols.Tls12,
                        stage3Cts.Token).ConfigureAwait(false);
                    tls12Accepted = fallback.Protocol == SslProtocols.Tls12;
                    tls12Cipher = fallback.CipherSuite;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException)
                {
                    tls12Accepted = null;
                }
                catch (Exception ex) when (ex is AuthenticationException or IOException or SocketException)
                {
                    tls12Accepted = false;
                }
            }

            var details = new TlsProbeDetails(
                SniHost: IPAddress.TryParse(targetHost, out _) ? null : ShieldDeclarations.SanitizeUntrustedSingleLine(targetHost, 128),
                NegotiatedProtocol: primary.Protocol.ToString(),
                NegotiatedCipherSuite: primary.CipherSuite,
                AlpnProtocol: primary.AlpnProtocol,
                CertificateTrusted: primary.PolicyErrors == SslPolicyErrors.None,
                SslPolicyErrorsSummary: primary.PolicyErrors.ToString(),
                CertificateSubject: primary.Subject,
                CertificateIssuer: primary.Issuer,
                CertificateNotBeforeUtc: primary.NotBeforeUtc,
                CertificateNotAfterUtc: primary.NotAfterUtc,
                CertificatePublicKeyAlgorithm: primary.PublicKeyAlgorithm,
                CertificateKeySizeBits: primary.KeySizeBits,
                CertificateSignatureAlgorithm: primary.SignatureAlgorithm,
                CertificateSha256Thumbprint: primary.Sha256Thumbprint,
                HybridPqcObserved: hybridObserved,
                ObservedHybridGroup: observedGroup,
                HybridCheckNote: hybridNote,
                Tls12FallbackChecked: opts.CheckTls12Fallback,
                Tls12Accepted: tls12Accepted,
                Tls12CipherSuite: tls12Cipher);

            List<CryptoFinding> findings = AnalyzeTlsProbe(target.RawTarget, primary, details);
            IReadOnlyList<RecommendationItem> recs = RecommendationEngine.BuildForFindings(findings);

            return new ProbeReport(
                Protocol: ProbeProtocol.Tls,
                Target: target.RawTarget,
                StartedAtUtc: startedAt,
                CompletedAtUtc: DateTimeOffset.UtcNow,
                Succeeded: true,
                ErrorMessage: null,
                TlsDetails: details,
                SshDetails: null,
                Findings: findings,
                Recommendations: recs);
        }
        catch (Exception ex)
        {
            (ProbeErrorKind errKind, string msg, string plainCause, string remediation) =
                ProbeNetworkHelper.ClassifyProbeException(ex, ProbeProtocol.Tls, opts.Timeout, cancellationToken);

            return new ProbeReport(
                Protocol: ProbeProtocol.Tls,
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

    private sealed record SslProbeSnapshot(
        SslProtocols Protocol,
        string CipherSuite,
        string? AlpnProtocol,
        SslPolicyErrors PolicyErrors,
        string? Subject,
        string? Issuer,
        DateTimeOffset? NotBeforeUtc,
        DateTimeOffset? NotAfterUtc,
        string? PublicKeyAlgorithm,
        int? KeySizeBits,
        string? SignatureAlgorithm,
        string? Sha256Thumbprint);

    private static async Task<SslProbeSnapshot> RunSslStreamInspectionAsync(
        ProbeTarget target,
        string targetHost,
        SslProtocols allowedProtocols,
        CancellationToken ct)
    {
        using Socket socket = await ProbeNetworkHelper.ConnectTcpAsync(target.Host, target.Port, ct).ConfigureAwait(false);
        using var netStream = new NetworkStream(socket, ownsSocket: false);

        SslPolicyErrors observedErrors = SslPolicyErrors.None;
        using var sslStream = new SslStream(
            netStream,
            leaveInnerStreamOpen: true,
            userCertificateValidationCallback: (_, _, _, errors) =>
            {
                observedErrors = errors;
                // Passive inspector records chain/name errors honestly while finishing metadata readout.
                return true;
            });

        var authOptions = new SslClientAuthenticationOptions
        {
            TargetHost = targetHost,
            EnabledSslProtocols = allowedProtocols,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        };

        await sslStream.AuthenticateAsClientAsync(authOptions, ct).ConfigureAwait(false);

        string? subject = null;
        string? issuer = null;
        DateTimeOffset? notBefore = null;
        DateTimeOffset? notAfter = null;
        string? pkAlg = null;
        int? keyBits = null;
        string? sigAlg = null;
        string? thumbprint = null;

        if (sslStream.RemoteCertificate != null)
        {
            using var cert = new X509Certificate2(sslStream.RemoteCertificate);
            subject = ShieldDeclarations.SanitizeUntrustedSingleLine(cert.Subject, 128);
            issuer = ShieldDeclarations.SanitizeUntrustedSingleLine(cert.Issuer, 128);
            notBefore = new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero);
            notAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            sigAlg = ShieldDeclarations.SanitizeUntrustedSingleLine(cert.SignatureAlgorithm.FriendlyName ?? cert.SignatureAlgorithm.Value, 64);
            thumbprint = cert.GetCertHashString(HashAlgorithmName.SHA256);

            using RSA? rsa = cert.GetRSAPublicKey();
            if (rsa != null)
            {
                pkAlg = $"RSA-{rsa.KeySize}";
                keyBits = rsa.KeySize;
            }
            else
            {
                using ECDsa? ecdsa = cert.GetECDsaPublicKey();
                if (ecdsa != null)
                {
                    pkAlg = $"ECDSA-P{ecdsa.KeySize}";
                    keyBits = ecdsa.KeySize;
                }
                else
                {
                    pkAlg = ShieldDeclarations.SanitizeUntrustedSingleLine(cert.PublicKey.Oid.FriendlyName ?? cert.PublicKey.Oid.Value, 64);
                }
            }
        }

        string alpn = sslStream.NegotiatedApplicationProtocol.Protocol.Length > 0
            ? ShieldDeclarations.SanitizeUntrustedSingleLine(Encoding.ASCII.GetString(sslStream.NegotiatedApplicationProtocol.Protocol.Span), 32)
            : string.Empty;

        return new SslProbeSnapshot(
            Protocol: sslStream.SslProtocol,
            CipherSuite: sslStream.NegotiatedCipherSuite.ToString(),
            AlpnProtocol: string.IsNullOrEmpty(alpn) ? null : alpn,
            PolicyErrors: observedErrors,
            Subject: subject,
            Issuer: issuer,
            NotBeforeUtc: notBefore,
            NotAfterUtc: notAfter,
            PublicKeyAlgorithm: pkAlg,
            KeySizeBits: keyBits,
            SignatureAlgorithm: sigAlg,
            Sha256Thumbprint: thumbprint);
    }

    private static async Task<(bool Observed, string? GroupName, string Note)> ProbeTls13HybridKexAsync(
        ProbeTarget target,
        string targetHost,
        CancellationToken ct)
    {
        using Socket socket = await ProbeNetworkHelper.ConnectTcpAsync(target.Host, target.Port, ct).ConfigureAwait(false);
        using var stream = new NetworkStream(socket, ownsSocket: false);

        byte[] clientHello = BuildTls13HybridProbeClientHello(targetHost);
        await stream.WriteAsync(clientHello, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        byte[] recordHdr = new byte[5];
        int totalPayloadRead = 0;

        for (int rec = 0; rec < MaxTlsProbeRecords; rec++)
        {
            if (!await TryReadExactAsync(stream, recordHdr, ct).ConfigureAwait(false))
            {
                return (false, null, "Peer closed TLS connection during RFC 8446 hybrid KEX check.");
            }

            byte contentType = recordHdr[0];
            int recLen = BinaryPrimitives.ReadUInt16BigEndian(recordHdr.AsSpan(3, 2));
            if (recLen <= 0 || recLen > MaxTlsProbeRecordPayloadBytes || totalPayloadRead + recLen > MaxTlsProbeRecordPayloadBytes)
            {
                return (false, null, $"TLS probe record length {recLen} exceeded {MaxTlsProbeRecordPayloadBytes} B cap.");
            }

            byte[] payload = new byte[recLen];
            if (!await TryReadExactAsync(stream, payload, ct).ConfigureAwait(false))
            {
                return (false, null, "TLS record payload truncated.");
            }
            totalPayloadRead += recLen;

            if (contentType == ContentTypeAlert && recLen >= 2)
            {
                return (false, null, $"Peer returned TLS Alert (level={payload[0]}, description={payload[1]}).");
            }

            if (contentType == ContentTypeHandshake && recLen >= 4 && payload[0] == HandshakeServerHello)
            {
                return ParseServerHelloKeyShare(payload.AsSpan(4));
            }
        }

        return (false, null, "Did not observe TLS 1.3 ServerHello/HelloRetryRequest within record cap.");
    }

    internal static (bool Observed, string? GroupName, string Note) ParseServerHelloKeyShare(ReadOnlySpan<byte> body)
    {
        if (body.Length < 2 + 32 + 1 + 2 + 1)
        {
            return (false, null, "Malformed TLS ServerHello length.");
        }

        ReadOnlySpan<byte> serverRandom = body.Slice(2, 32);
        bool isHelloRetryRequest = serverRandom.SequenceEqual(HelloRetryRequestMagic);

        int off = 2 + 32;
        byte sessionIdLen = body[off++];
        if (off + sessionIdLen + 3 > body.Length)
        {
            return (false, null, "Malformed TLS ServerHello session_id.");
        }

        off += sessionIdLen;
        off += 2; // cipher_suite
        off += 1; // compression_method

        if (off + 2 > body.Length)
        {
            return (false, null, "ServerHello lacks TLS 1.3 extensions (classical TLS 1.2 or earlier).");
        }

        ushort extTotalLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(off, 2));
        off += 2;
        int extEnd = Math.Min(body.Length, off + extTotalLen);

        while (off + 4 <= extEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(off, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(off + 2, 2));
            off += 4;
            if (off + extLen > extEnd)
            {
                break;
            }

            if (extType == 0x0033 && extLen >= 2) // key_share
            {
                ushort groupId = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(off, 2));
                string groupName = MapNamedGroupName(groupId);
                bool isHybrid = groupId is 0x11EC or 0x11EB or 0x11ED or 0x6399;
                if (isHybrid)
                {
                    string via = isHelloRetryRequest ? "HelloRetryRequest" : "ServerHello";
                    return (true, groupName, $"Hybrid PQC group {groupName} (0x{groupId:X4}) selected via {via}.");
                }

                return (false, groupName, $"Server selected classical group {groupName} (0x{groupId:X4}) over offered X25519 key_share; verify OpenSSL 3.5+ / server group order.");
            }

            off += extLen;
        }

        return (false, null, "No TLS 1.3 key_share extension observed in ServerHello.");
    }

    private static string MapNamedGroupName(ushort groupId) => groupId switch
    {
        0x11EC => "X25519MLKEM768",
        0x11EB => "SecP256r1MLKEM768",
        0x11ED => "SecP384r1MLKEM1024",
        0x6399 => "X25519Kyber768Draft00",
        0x001D => "X25519",
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        _ => $"0x{groupId:X4}"
    };

    private static byte[] BuildTls13HybridProbeClientHello(string targetHost)
    {
        using var ms = new MemoryStream(512);
        using var extStream = new MemoryStream(256);

        // RFC 6066: omit SNI when targetHost is an IP literal; Punycode-encode IDN hostnames.
        if (!string.IsNullOrWhiteSpace(targetHost) && !IPAddress.TryParse(targetHost, out _))
        {
            string asciiHost = targetHost;
            try
            {
                asciiHost = new IdnMapping().GetAscii(targetHost);
            }
            catch (ArgumentException)
            {
                // Fall back to sanitized ASCII if hostname cannot be Punycode-encoded.
            }

            byte[] hostBytes = Encoding.ASCII.GetBytes(asciiHost);
            if (hostBytes.Length is > 0 and <= 253)
            {
                WriteUInt16BE(extStream, 0x0000); // server_name
                WriteUInt16BE(extStream, (ushort)(5 + hostBytes.Length));
                WriteUInt16BE(extStream, (ushort)(3 + hostBytes.Length));
                extStream.WriteByte(0x00); // host_name
                WriteUInt16BE(extStream, (ushort)hostBytes.Length);
                extStream.Write(hostBytes);
            }
        }

        // supported_versions (0x002B): TLS 1.3 only
        WriteUInt16BE(extStream, 0x002B);
        WriteUInt16BE(extStream, 3);
        extStream.WriteByte(2);
        WriteUInt16BE(extStream, 0x0304);

        // supported_groups (0x000A): PQC hybrid groups first, then classical fallback
        ushort[] groups = [0x11EC, 0x11EB, 0x11ED, 0x6399, 0x001D, 0x0017, 0x0018];
        WriteUInt16BE(extStream, 0x000A);
        WriteUInt16BE(extStream, (ushort)(2 + (groups.Length * 2)));
        WriteUInt16BE(extStream, (ushort)(groups.Length * 2));
        foreach (ushort g in groups)
        {
            WriteUInt16BE(extStream, g);
        }

        // signature_algorithms (0x000D)
        ushort[] sigAlgs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805];
        WriteUInt16BE(extStream, 0x000D);
        WriteUInt16BE(extStream, (ushort)(2 + (sigAlgs.Length * 2)));
        WriteUInt16BE(extStream, (ushort)(sigAlgs.Length * 2));
        foreach (ushort s in sigAlgs)
        {
            WriteUInt16BE(extStream, s);
        }

        // key_share (0x0033): valid 32B X25519 share so server either picks 0x001D or sends HRR for 0x11EC
        byte[] x25519Share = new byte[32];
        RandomNumberGenerator.Fill(x25519Share);
        WriteUInt16BE(extStream, 0x0033);
        WriteUInt16BE(extStream, (ushort)(2 + 2 + 2 + 32));
        WriteUInt16BE(extStream, 2 + 2 + 32);
        WriteUInt16BE(extStream, 0x001D);
        WriteUInt16BE(extStream, 32);
        extStream.Write(x25519Share);

        byte[] exts = extStream.ToArray();

        using var body = new MemoryStream(512);
        WriteUInt16BE(body, 0x0303); // legacy_version TLS 1.2
        byte[] rnd = new byte[32];
        RandomNumberGenerator.Fill(rnd);
        body.Write(rnd);
        body.WriteByte(32); // legacy_session_id len
        byte[] sid = new byte[32];
        RandomNumberGenerator.Fill(sid);
        body.Write(sid);

        // cipher_suites
        WriteUInt16BE(body, 6);
        WriteUInt16BE(body, 0x1302); // TLS_AES_256_GCM_SHA384
        WriteUInt16BE(body, 0x1303); // TLS_CHACHA20_POLY1305_SHA256
        WriteUInt16BE(body, 0x1301); // TLS_AES_128_GCM_SHA256

        body.WriteByte(1); // compression methods len
        body.WriteByte(0); // null

        WriteUInt16BE(body, (ushort)exts.Length);
        body.Write(exts);

        byte[] bodyBytes = body.ToArray();
        int hsLen = bodyBytes.Length;
        int recLen = 4 + hsLen;

        ms.WriteByte(ContentTypeHandshake);
        WriteUInt16BE(ms, 0x0301);
        WriteUInt16BE(ms, (ushort)recLen);
        ms.WriteByte(0x01); // ClientHello
        ms.WriteByte((byte)((hsLen >> 16) & 0xFF));
        ms.WriteByte((byte)((hsLen >> 8) & 0xFF));
        ms.WriteByte((byte)(hsLen & 0xFF));
        ms.Write(bodyBytes);
        return ms.ToArray();
    }

    private static List<CryptoFinding> AnalyzeTlsProbe(string endpoint, SslProbeSnapshot primary, TlsProbeDetails details)
    {
        var findings = new List<CryptoFinding>();
        string logicalLoc = $"tls://{endpoint}";

        if (primary.PolicyErrors != SslPolicyErrors.None)
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-PROBE-TLS-CERT-UNTRUSTED",
                Title: "TLS Endpoint Certificate Failed Chain/Hostname Validation",
                AssetKind: CryptoAssetKind.Certificate,
                Algorithm: details.CertificatePublicKeyAlgorithm ?? "X.509",
                QuantumRisk: QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.High,
                Priority: MigrationPriority.P1,
                StandardsMapping: "RFC 5280 / CA/B Forum",
                TargetPathOrEndpoint: endpoint,
                LineNumber: null,
                LogicalLocation: logicalLoc,
                CanonicalEvidence: $"Protocol=TLS; SslPolicyErrors={details.SslPolicyErrorsSummary}",
                RecommendationId: "REC-P1-TLS-CERT-VALIDATION"));
        }

        if (primary.Protocol != SslProtocols.Tls13)
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-PROBE-TLS-NON-TLS13",
                Title: $"TLS Endpoint Negotiated {primary.Protocol} Instead of TLS 1.3",
                AssetKind: CryptoAssetKind.ProtocolEndpoint,
                Algorithm: primary.Protocol.ToString(),
                QuantumRisk: QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.High,
                Priority: MigrationPriority.P1,
                StandardsMapping: "RFC 8446 / NIST FIPS 203",
                TargetPathOrEndpoint: endpoint,
                LineNumber: null,
                LogicalLocation: logicalLoc,
                CanonicalEvidence: $"Protocol=TLS; Negotiated={primary.Protocol}; Cipher={details.NegotiatedCipherSuite}",
                RecommendationId: "REC-P1-TLS-HYBRID-KEX-NGINX"));
        }

        if (details.Tls12Accepted == true)
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-PROBE-TLS12-FALLBACK",
                Title: "TLS Endpoint Accepts Classical TLS 1.2 Fallback Connections",
                AssetKind: CryptoAssetKind.ProtocolEndpoint,
                Algorithm: details.Tls12CipherSuite ?? "TLS 1.2",
                QuantumRisk: QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.Medium,
                Priority: MigrationPriority.P1,
                StandardsMapping: "RFC 8446 / NSA CNSA 2.0",
                TargetPathOrEndpoint: endpoint,
                LineNumber: null,
                LogicalLocation: logicalLoc,
                CanonicalEvidence: $"Protocol=TLS12; FallbackAccepted=true; Cipher={details.Tls12CipherSuite}",
                RecommendationId: "REC-P1-TLS-DISABLE-TLS12-FALLBACK"));
        }

        if (details.HybridPqcObserved)
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-PROBE-TLS-HYBRID-PQC",
                Title: "TLS 1.3 Endpoint Observed Selecting Hybrid PQC Key Exchange Group",
                AssetKind: CryptoAssetKind.ProtocolEndpoint,
                Algorithm: details.ObservedHybridGroup ?? "Hybrid PQC KEX",
                QuantumRisk: QuantumRisk.HybridPqc,
                Severity: CryptoSeverity.Info,
                Priority: MigrationPriority.Info,
                StandardsMapping: "NIST FIPS 203 / TLS 1.3 Hybrid Key Exchange",
                TargetPathOrEndpoint: endpoint,
                LineNumber: null,
                LogicalLocation: logicalLoc,
                CanonicalEvidence: $"Protocol=TLS13; ObservedGroup={details.ObservedHybridGroup}",
                RecommendationId: string.Empty));
        }
        else
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-PROBE-TLS-NO-HYBRID-OBSERVED",
                Title: "TLS Endpoint Did Not Select Hybrid PQC Key Exchange in HRR Probe",
                AssetKind: CryptoAssetKind.ProtocolEndpoint,
                Algorithm: details.ObservedHybridGroup ?? primary.Protocol.ToString(),
                QuantumRisk: QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.High,
                Priority: MigrationPriority.P1,
                StandardsMapping: "NIST FIPS 203 (X25519MLKEM768) / OpenSSL 3.5+",
                TargetPathOrEndpoint: endpoint,
                LineNumber: null,
                LogicalLocation: logicalLoc,
                CanonicalEvidence: $"Protocol={primary.Protocol}; HybridPqcObserved=false",
                RecommendationId: "REC-P1-TLS-HYBRID-KEX-NGINX"));
        }

        if (details.CertificateKeySizeBits is < 2048 && (details.CertificatePublicKeyAlgorithm?.StartsWith("RSA", StringComparison.OrdinalIgnoreCase) ?? false))
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-PROBE-TLS-WEAK-CERT",
                Title: "TLS Leaf Certificate Uses Weak < 2048-bit RSA Key",
                AssetKind: CryptoAssetKind.Certificate,
                Algorithm: details.CertificatePublicKeyAlgorithm,
                QuantumRisk: QuantumRisk.BrokenClassical,
                Severity: CryptoSeverity.Critical,
                Priority: MigrationPriority.P0,
                StandardsMapping: "NIST SP 800-131A Rev. 2",
                TargetPathOrEndpoint: endpoint,
                LineNumber: null,
                LogicalLocation: logicalLoc,
                CanonicalEvidence: $"CertKey={details.CertificatePublicKeyAlgorithm}; Thumbprint={details.CertificateSha256Thumbprint}",
                RecommendationId: "REC-P0-BROKEN-HASH-CIPHER",
                KeySizeBits: details.CertificateKeySizeBits));
        }

        return findings;
    }

    private static void WriteUInt16BE(Stream s, ushort val)
    {
        Span<byte> buf = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(buf, val);
        s.Write(buf);
    }

    private static async Task<bool> TryReadExactAsync(Stream stream, Memory<byte> dest, CancellationToken ct)
    {
        int off = 0;
        while (off < dest.Length)
        {
            int n = await stream.ReadAsync(dest.Slice(off), ct).ConfigureAwait(false);
            if (n == 0)
            {
                return false;
            }
            off += n;
        }
        return true;
    }
}
