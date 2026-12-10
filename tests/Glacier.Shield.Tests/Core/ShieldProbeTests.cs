namespace Glacier.Shield.Tests.Core;

using System;
using System.Buffers.Binary;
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
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Probing;
using Xunit;

public sealed class ShieldProbeTests
{
    [Fact]
    public void ProbeTargetAndOptions_ValidateInputsAndTimeoutBounds()
    {
        Assert.True(ProbeTarget.TryParse("example.com", 443, out ProbeTarget? t1, out _));
        Assert.Equal("example.com", t1!.Host);
        Assert.Equal((ushort)443, t1.Port);

        Assert.True(ProbeTarget.TryParse("[::1]:2222", 22, out ProbeTarget? t2, out _));
        Assert.Equal("::1", t2!.Host);
        Assert.Equal((ushort)2222, t2.Port);

        Assert.False(ProbeTarget.TryParse("bad host\n", 443, out _, out _));
        Assert.False(ProbeTarget.TryParse("example.com:0", 443, out _, out _));
        Assert.False(ProbeTarget.TryParse("example.com:70000", 443, out _, out _));

        Assert.True(ProbeTarget.TryParse("65.21.55.250:443@glacier.cowleyshouse.co.uk", 443, out ProbeTarget? t3, out _));
        Assert.Equal("65.21.55.250", t3!.Host);
        Assert.Equal((ushort)443, t3.Port);
        Assert.Equal("glacier.cowleyshouse.co.uk", t3.SniHost);
        Assert.Equal("65.21.55.250:443@glacier.cowleyshouse.co.uk", t3.RawTarget);

        Assert.True(ProbeTarget.TryParse("[::1]:8443@edge.example.com", 443, out ProbeTarget? t4, out _));
        Assert.Equal("::1", t4!.Host);
        Assert.Equal((ushort)8443, t4.Port);
        Assert.Equal("edge.example.com", t4.SniHost);
        Assert.Equal("[::1]:8443@edge.example.com", t4.RawTarget);

        Assert.True(ProbeTarget.TryParse("192.0.2.10@alt.example.com", 443, out ProbeTarget? t5, out _));
        Assert.Equal("192.0.2.10", t5!.Host);
        Assert.Equal((ushort)443, t5.Port);
        Assert.Equal("alt.example.com", t5.SniHost);

        Assert.False(ProbeTarget.TryParse("@sni.only", 443, out _, out _));
        Assert.False(ProbeTarget.TryParse("example.com@", 443, out _, out _));
        Assert.False(ProbeTarget.TryParse("example.com@a@b", 443, out _, out _));
        Assert.False(ProbeTarget.TryParse("example.com@bad:443", 443, out _, out _));
        Assert.False(ProbeTarget.TryParse("example.com@bad/path", 443, out _, out _));

        Assert.Throws<ArgumentOutOfRangeException>(() => new ProbeOptions { Timeout = TimeSpan.FromMilliseconds(100) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProbeOptions { Timeout = TimeSpan.FromSeconds(31) }.Validate());
    }

    [Fact]
    public async Task SshProbeClient_ParsesHybridPqcKex_SanitizesBanner_AndRejectsOversizedPacket()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync();
            using NetworkStream ns = client.GetStream();

            // Banner containing ANSI escape injection that MUST be stripped
            byte[] banner = Encoding.ASCII.GetBytes("SSH-2.0-OpenSSH_10.0\x1b[31mEvil\r\n");
            await ns.WriteAsync(banner);
            await ns.FlushAsync();

            byte[] rx = new byte[256];
            _ = await ns.ReadAsync(rx);

            byte[] pkt = BuildSshKexInitPacket(
                kex: "mlkem768x25519-sha256,curve25519-sha256",
                hostKey: "ssh-ed25519",
                cipher: "aes256-gcm@openssh.com",
                mac: "hmac-sha2-256-etm@openssh.com");
            await ns.WriteAsync(pkt);
            await ns.FlushAsync();
        });

        Assert.True(ProbeTarget.TryParse($"127.0.0.1:{port}", 22, out ProbeTarget? target, out _));
        ProbeReport report = await SshProbeClient.ProbeAsync(target!, new ProbeOptions { Timeout = TimeSpan.FromSeconds(5) });
        await serverTask;

        Assert.True(report.Succeeded, report.ErrorMessage);
        Assert.NotNull(report.SshDetails);
        Assert.True(report.SshDetails!.HybridPqcOffered);
        Assert.Contains("mlkem768x25519-sha256", report.SshDetails.OfferedHybridKexAlgorithms);
        Assert.DoesNotContain("\x1b", report.SshDetails.ServerBanner, StringComparison.Ordinal);

        // Oversized packet length (> 32 KiB) must be rejected immediately without allocating payload
        Task badServerTask = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync();
            using NetworkStream ns = client.GetStream();
            await ns.WriteAsync("SSH-2.0-OpenSSH_9.9\r\n"u8.ToArray());
            byte[] rx = new byte[128];
            _ = await ns.ReadAsync(rx);
            byte[] hdr = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(hdr, 64_000);
            await ns.WriteAsync(hdr);
        });

        ProbeReport badReport = await SshProbeClient.ProbeAsync(target!, new ProbeOptions { Timeout = TimeSpan.FromSeconds(5) });
        await badServerTask;
        Assert.False(badReport.Succeeded);
        Assert.Contains("32768", badReport.ErrorMessage ?? string.Empty, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TlsProbeClient_InspectsLoopbackSslStreamMetadata_AndParsesHelloRetryRequestHybridGroup()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=probe-test.local", ecdsa, HashAlgorithmName.SHA256);
        using X509Certificate2 ephemeralCert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
        using X509Certificate2 cert = X509CertificateLoader.LoadPkcs12(
            ephemeralCert.Export(X509ContentType.Pkcs12),
            ReadOnlySpan<char>.Empty);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

        // Handle 2 connections: 1) SslStream cert+cipher probe, 2) Raw ClientHello -> HRR(0x11EC)
        Task serverTask = Task.Run(async () =>
        {
            using (TcpClient c1 = await listener.AcceptTcpClientAsync())
            using (var ssl = new SslStream(c1.GetStream(), false))
            {
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12
                });
            }

            using (TcpClient c2 = await listener.AcceptTcpClientAsync())
            using (NetworkStream ns = c2.GetStream())
            {
                byte[] rx = new byte[2048];
                _ = await ns.ReadAsync(rx);
                await ns.WriteAsync(BuildTls13HelloRetryRequest(0x11EC)); // X25519MLKEM768
                await ns.FlushAsync();
            }
        });

        Assert.True(ProbeTarget.TryParse($"127.0.0.1:{port}", 443, out ProbeTarget? target, out _));
        ProbeReport report = await TlsProbeClient.ProbeAsync(target!, new ProbeOptions { Timeout = TimeSpan.FromSeconds(5) });
        await serverTask;

        Assert.True(report.Succeeded, report.ErrorMessage);
        Assert.NotNull(report.TlsDetails);
        Assert.False(report.TlsDetails!.CertificateTrusted); // Self-signed cert chain error recorded honestly
        Assert.Equal("ECDSA-P256", report.TlsDetails.CertificatePublicKeyAlgorithm);
        Assert.True(report.TlsDetails.HybridPqcObserved);
        Assert.Equal("X25519MLKEM768", report.TlsDetails.ObservedHybridGroup);

        CryptoFinding untrusted = Assert.Single(report.Findings, f => f.RuleId == "SHIELD-PROBE-TLS-CERT-UNTRUSTED");
        Assert.Equal("REC-P1-TLS-CERT-VALIDATION", untrusted.RecommendationId);
        Assert.Contains(report.Recommendations, r => r.Id == "REC-P1-TLS-CERT-VALIDATION");
        Assert.DoesNotContain(report.Recommendations, r => r.Id == "REC-P0-TLS-LEGACY-PROTOCOLS");
        Assert.DoesNotContain(report.Recommendations, r => r.Id == "REC-P1-TLS-HYBRID-KEX-NGINX");
    }

    [Fact]
    public async Task SshProbeClient_MapsWeakCipherAndMacToOpenSshRecommendation()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync();
            using NetworkStream ns = client.GetStream();

            await ns.WriteAsync("SSH-2.0-OpenSSH_10.0\r\n"u8.ToArray());
            await ns.FlushAsync();

            byte[] rx = new byte[256];
            _ = await ns.ReadAsync(rx);

            byte[] pkt = BuildSshKexInitPacket(
                kex: "mlkem768x25519-sha256",
                hostKey: "ssh-ed25519",
                cipher: "chacha20-poly1305@openssh.com,aes256-cbc",
                mac: "umac-64-etm@openssh.com,hmac-sha1-etm@openssh.com");
            await ns.WriteAsync(pkt);
            await ns.FlushAsync();
        });

        Assert.True(ProbeTarget.TryParse($"127.0.0.1:{port}", 22, out ProbeTarget? target, out _));
        ProbeReport report = await SshProbeClient.ProbeAsync(target!, new ProbeOptions { Timeout = TimeSpan.FromSeconds(5) });
        await serverTask;

        Assert.True(report.Succeeded, report.ErrorMessage);
        CryptoFinding weak = Assert.Single(report.Findings, f => f.RuleId == "SHIELD-PROBE-SSH-WEAK-CIPHER-MAC");
        Assert.Equal("REC-P0-SSH-WEAK-CIPHER-MAC", weak.RecommendationId);

        RecommendationItem rec = Assert.Single(report.Recommendations, r => r.Id == "REC-P0-SSH-WEAK-CIPHER-MAC");
        Assert.Equal(MigrationPriority.P0, rec.Priority);
        Assert.Equal("OpenSSH", rec.Stack);
        Assert.Contains("chacha20-poly1305@openssh.com,aes256-gcm@openssh.com", rec.IllustrativeSnippet, StringComparison.Ordinal);
        Assert.Contains("hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com", rec.IllustrativeSnippet, StringComparison.Ordinal);
        Assert.DoesNotContain(report.Recommendations, r => r.Id == "REC-P0-BROKEN-HASH-CIPHER");
    }

    [Fact]
    public async Task TlsProbeClient_MapsTls12Fallback_AndSuppressesHybridKexRecWhenHybridObserved()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=fallback-test.local", ecdsa, HashAlgorithmName.SHA256);
        using X509Certificate2 ephemeralCert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
        using X509Certificate2 cert = X509CertificateLoader.LoadPkcs12(
            ephemeralCert.Export(X509ContentType.Pkcs12),
            ReadOnlySpan<char>.Empty);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

        // 3 connections: 1) primary TLS 1.3 SslStream, 2) raw ClientHello -> HRR(0x11EC), 3) TLS 1.2 fallback SslStream
        Task serverTask = Task.Run(async () =>
        {
            using (TcpClient c1 = await listener.AcceptTcpClientAsync())
            using (var ssl1 = new SslStream(c1.GetStream(), false))
            {
                await ssl1.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12
                });
            }

            using (TcpClient c2 = await listener.AcceptTcpClientAsync())
            using (NetworkStream ns = c2.GetStream())
            {
                byte[] rx = new byte[2048];
                _ = await ns.ReadAsync(rx);
                await ns.WriteAsync(BuildTls13HelloRetryRequest(0x11EC));
                await ns.FlushAsync();
            }

            using (TcpClient c3 = await listener.AcceptTcpClientAsync())
            using (var ssl3 = new SslStream(c3.GetStream(), false))
            {
                await ssl3.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12
                });
            }
        });

        Assert.True(ProbeTarget.TryParse($"127.0.0.1:{port}@sni-vhost.local", 443, out ProbeTarget? target, out _));
        ProbeReport report = await TlsProbeClient.ProbeAsync(target!, new ProbeOptions
        {
            Timeout = TimeSpan.FromSeconds(5),
            CheckTls12Fallback = true
        });
        await serverTask;

        Assert.True(report.Succeeded, report.ErrorMessage);
        Assert.Equal("sni-vhost.local", report.TlsDetails!.SniHost);
        Assert.Equal($"127.0.0.1:{port}@sni-vhost.local", report.Target);
        CryptoFinding tls12 = Assert.Single(report.Findings, f => f.RuleId == "SHIELD-PROBE-TLS12-FALLBACK");
        Assert.Equal("REC-P1-TLS-DISABLE-TLS12-FALLBACK", tls12.RecommendationId);

        CryptoFinding untrusted = Assert.Single(report.Findings, f => f.RuleId == "SHIELD-PROBE-TLS-CERT-UNTRUSTED");
        Assert.Equal("REC-P1-TLS-CERT-VALIDATION", untrusted.RecommendationId);

        Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-PROBE-TLS-HYBRID-PQC");
        Assert.Contains(report.Recommendations, r => r.Id == "REC-P1-TLS-DISABLE-TLS12-FALLBACK" && r.IllustrativeSnippet.Contains("ssl_protocols TLSv1.3;", StringComparison.Ordinal));
        Assert.Contains(report.Recommendations, r => r.Id == "REC-P1-TLS-CERT-VALIDATION");
        Assert.DoesNotContain(report.Recommendations, r => r.Id == "REC-P1-TLS-HYBRID-KEX-NGINX");
        Assert.DoesNotContain(report.Recommendations, r => r.Id == "REC-P0-TLS-LEGACY-PROTOCOLS");
    }

    [Fact]
    public async Task TlsProbeClient_PreservesStage1MetadataWhenStage2TimesOut_AndClassifiesConnectionRefusedAndTimeout()
    {
        // 1. Stage 1 succeeds, Stage 2 hangs until timeout -> Stage 1 cert/protocol preserved
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=partial-tls.local", ecdsa, HashAlgorithmName.SHA256);
        using X509Certificate2 ephemeralCert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
        using X509Certificate2 cert = X509CertificateLoader.LoadPkcs12(
            ephemeralCert.Export(X509ContentType.Pkcs12),
            ReadOnlySpan<char>.Empty);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

        using var releaseHungStage2 = new ManualResetEventSlim(false);
        Task serverTask = Task.Run(async () =>
        {
            using (TcpClient c1 = await listener.AcceptTcpClientAsync())
            using (var ssl = new SslStream(c1.GetStream(), false))
            {
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12
                });
            }

            using TcpClient c2 = await listener.AcceptTcpClientAsync();
            releaseHungStage2.Wait(TimeSpan.FromSeconds(5));
        });

        Assert.True(ProbeTarget.TryParse($"127.0.0.1:{port}", 443, out ProbeTarget? partialTarget, out _));
        ProbeReport partialReport = await TlsProbeClient.ProbeAsync(
            partialTarget!,
            new ProbeOptions { Timeout = TimeSpan.FromMilliseconds(700) });
        releaseHungStage2.Set();
        await serverTask;

        Assert.True(partialReport.Succeeded, partialReport.ErrorMessage);
        Assert.NotNull(partialReport.TlsDetails);
        Assert.Equal("ECDSA-P256", partialReport.TlsDetails!.CertificatePublicKeyAlgorithm);
        Assert.Contains("primary TLS certificate and cipher inspection succeeded", partialReport.TlsDetails.HybridCheckNote, StringComparison.OrdinalIgnoreCase);

        // 2. Unused local port -> ConnectionRefused with plain-English cause & remediation
        using var unusedListener = new TcpListener(IPAddress.Loopback, 0);
        unusedListener.Start();
        ushort closedPort = (ushort)((IPEndPoint)unusedListener.LocalEndpoint).Port;
        unusedListener.Stop();

        Assert.True(ProbeTarget.TryParse($"127.0.0.1:{closedPort}", 443, out ProbeTarget? refusedTarget, out _));
        ProbeReport refusedReport = await TlsProbeClient.ProbeAsync(refusedTarget!, new ProbeOptions { Timeout = ProbeOptions.DefaultTimeout });
        Assert.False(refusedReport.Succeeded);
        Assert.Equal(ProbeErrorKind.ConnectionRefused, refusedReport.ErrorKind);
        Assert.False(string.IsNullOrWhiteSpace(refusedReport.ErrorCausePlainEnglish));
        Assert.False(string.IsNullOrWhiteSpace(refusedReport.ErrorRemediation));

        // 3. Silent TCP listener -> Timeout
        using var silentListener = new TcpListener(IPAddress.Loopback, 0);
        silentListener.Start();
        ushort silentPort = (ushort)((IPEndPoint)silentListener.LocalEndpoint).Port;
        using var releaseSilent = new ManualResetEventSlim(false);
        Task silentTask = Task.Run(async () =>
        {
            using TcpClient ignoredClient = await silentListener.AcceptTcpClientAsync();
            releaseSilent.Wait(TimeSpan.FromSeconds(5));
        });

        Assert.True(ProbeTarget.TryParse($"127.0.0.1:{silentPort}", 443, out ProbeTarget? timeoutTarget, out _));
        ProbeReport timeoutReport = await TlsProbeClient.ProbeAsync(timeoutTarget!, new ProbeOptions { Timeout = TimeSpan.FromMilliseconds(550) });
        releaseSilent.Set();
        await silentTask;

        Assert.False(timeoutReport.Succeeded);
        Assert.Equal(ProbeErrorKind.Timeout, timeoutReport.ErrorKind);
        Assert.Contains("timed out", timeoutReport.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SshProbeClient_ClassifiesLegacySsh1Banner_AndDroppedConnection()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

        Task server1Task = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync();
            using NetworkStream ns = client.GetStream();
            await ns.WriteAsync("SSH-1.5-LegacyDaemon\r\n"u8.ToArray());
            await ns.FlushAsync();
        });

        Assert.True(ProbeTarget.TryParse($"127.0.0.1:{port}", 22, out ProbeTarget? target, out _));
        ProbeReport ssh1Report = await SshProbeClient.ProbeAsync(target!, new ProbeOptions { Timeout = TimeSpan.FromSeconds(3) });
        await server1Task;

        Assert.False(ssh1Report.Succeeded);
        Assert.Equal(ProbeErrorKind.SshProtocolUnsupported, ssh1Report.ErrorKind);
        Assert.Contains("SSH-1", ssh1Report.ErrorCausePlainEnglish ?? string.Empty, StringComparison.Ordinal);

        Task serverDropTask = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync();
            using NetworkStream ns = client.GetStream();
            await ns.WriteAsync("SSH-2.0-OpenSSH_9.9\r\n"u8.ToArray());
            await ns.FlushAsync();
            byte[] rx = new byte[128];
            _ = await ns.ReadAsync(rx);
            client.Close();
        });

        ProbeReport dropReport = await SshProbeClient.ProbeAsync(target!, new ProbeOptions { Timeout = TimeSpan.FromSeconds(3) });
        await serverDropTask;

        Assert.False(dropReport.Succeeded);
        Assert.Equal(ProbeErrorKind.SshConnectionDropped, dropReport.ErrorKind);
        Assert.False(string.IsNullOrWhiteSpace(dropReport.ErrorRemediation));
    }

    private static byte[] BuildSshKexInitPacket(string kex, string hostKey, string cipher, string mac)
    {
        using var payload = new MemoryStream();
        payload.WriteByte(20); // SSH_MSG_KEXINIT
        Span<byte> cookie = stackalloc byte[16];
        cookie.Fill(0x42);
        payload.Write(cookie);
        WriteSshNameList(payload, kex);
        WriteSshNameList(payload, hostKey);
        WriteSshNameList(payload, cipher);
        WriteSshNameList(payload, cipher);
        WriteSshNameList(payload, mac);
        WriteSshNameList(payload, mac);
        WriteSshNameList(payload, "none");
        WriteSshNameList(payload, "none");
        WriteSshNameList(payload, "");
        WriteSshNameList(payload, "");
        payload.WriteByte(0); // first_kex_packet_follows
        payload.Write(new byte[4]); // reserved

        byte[] pBytes = payload.ToArray();
        int paddingLen = 8;
        int packetLen = 1 + pBytes.Length + paddingLen;
        byte[] packet = new byte[4 + packetLen];
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(0, 4), (uint)packetLen);
        packet[4] = (byte)paddingLen;
        pBytes.CopyTo(packet, 5);
        return packet;
    }

    private static void WriteSshNameList(Stream s, string list)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(list);
        Span<byte> lenBuf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(lenBuf, (uint)bytes.Length);
        s.Write(lenBuf);
        s.Write(bytes);
    }

    private static byte[] BuildTls13HelloRetryRequest(ushort selectedGroup)
    {
        byte[] hrrMagic =
        [
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
            0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
            0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
            0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
        ];

        using var body = new MemoryStream();
        body.Write([0x03, 0x03]); // TLS 1.2 legacy
        body.Write(hrrMagic);
        body.WriteByte(0); // session_id len
        body.Write([0x13, 0x02]); // TLS_AES_256_GCM_SHA384
        body.WriteByte(0); // compression

        // extensions: key_share (0x0033) with 2-byte selectedGroup
        Span<byte> ext = stackalloc byte[8];
        BinaryPrimitives.WriteUInt16BigEndian(ext.Slice(0, 2), 6);
        BinaryPrimitives.WriteUInt16BigEndian(ext.Slice(2, 2), 0x0033);
        BinaryPrimitives.WriteUInt16BigEndian(ext.Slice(4, 2), 2);
        BinaryPrimitives.WriteUInt16BigEndian(ext.Slice(6, 2), selectedGroup);
        body.Write(ext);

        byte[] b = body.ToArray();
        byte[] rec = new byte[5 + 4 + b.Length];
        rec[0] = 0x16;
        rec[1] = 0x03;
        rec[2] = 0x03;
        BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(3, 2), (ushort)(4 + b.Length));
        rec[5] = 0x02; // ServerHello
        rec[6] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(7, 2), (ushort)b.Length);
        b.CopyTo(rec, 9);
        return rec;
    }
}
