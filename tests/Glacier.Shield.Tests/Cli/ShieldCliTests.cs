namespace Glacier.Shield.Tests.Cli;

using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Shield.Cli;
using Glacier.Shield.Core.Compliance;
using Xunit;

public sealed class ShieldCliTests
{
    private static void AssertContainsDeclarations(string output)
    {
        Assert.Contains(ShieldDeclarations.CodeChangeDateUtc, output, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.RulesetDateUtc, output, StringComparison.Ordinal);
        Assert.Contains("READ-ONLY", output, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("AS IS", output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("--help")]
    [InlineData("-h")]
    [InlineData("version")]
    [InlineData("disclaimer")]
    public async Task Cli_HelpVersionDisclaimer_IncludeDeclarationsAndReturnZero(string? singleArg)
    {
        string[] args = singleArg == null ? Array.Empty<string>() : [singleArg];
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int code = await ShieldCliApp.RunAsync(args, stdout, stderr);

        Assert.Equal(0, code);
        Assert.True(string.IsNullOrEmpty(stderr.ToString()));
        AssertContainsDeclarations(stdout.ToString());
    }

    [Fact]
    public void Cli_AssemblyMetadataAttributes_MatchShieldDeclarationsDates()
    {
        Assembly coreAsm = typeof(ShieldDeclarations).Assembly;
        Assembly cliAsm = typeof(ShieldCliApp).Assembly;

        foreach (Assembly asm in new[] { coreAsm, cliAsm })
        {
            var attrs = asm.GetCustomAttributes<AssemblyMetadataAttribute>();
            Assert.Contains(attrs, a => a.Key == "CodeChangeDateUtc" && a.Value == ShieldDeclarations.CodeChangeDateUtc);
            Assert.Contains(attrs, a => a.Key == "RulesetDateUtc" && a.Value == ShieldDeclarations.RulesetDateUtc);
        }
    }

    [Theory]
    [InlineData("text")]
    [InlineData("markdown")]
    [InlineData("cbom")]
    [InlineData("sarif")]
    public async Task Cli_Recommend_AllFormats_ContainDeclarationsAndReturnZero(string format)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int code = await ShieldCliApp.RunAsync(["recommend", "--stack", "all", "--format", format], stdout, stderr);

        Assert.Equal(0, code);
        string text = stdout.ToString();
        AssertContainsDeclarations(text);

        if (format is "cbom" or "sarif")
        {
            using var doc = JsonDocument.Parse(text);
            Assert.NotNull(doc.RootElement.ToString());
        }
    }

    [Theory]
    [InlineData("text")]
    [InlineData("markdown")]
    [InlineData("cbom")]
    [InlineData("sarif")]
    public async Task Cli_Scan_AllFormats_AndOutFile_RespectReadOnlyAndFailOnExitCodes(string format)
    {
        string tempRoot = Directory.CreateTempSubdirectory("glacier_shield_cli_scan_").FullName;
        string outDir = Directory.CreateTempSubdirectory("glacier_shield_cli_out_").FullName;
        try
        {
            string csPath = Path.Combine(tempRoot, "LegacyCrypto.cs");
            await File.WriteAllTextAsync(csPath, "var h = MD5.Create();");

            using var stdout = new StringWriter();
            using var stderr = new StringWriter();

            // Default --fail-on none returns 0 even with P0 finding
            int okCode = await ShieldCliApp.RunAsync(["scan", tempRoot, "--format", format], stdout, stderr);
            Assert.Equal(0, okCode);
            AssertContainsDeclarations(stdout.ToString());

            // --fail-on p0 returns 1 while still writing full declarations into --out report
            string outFile = Path.Combine(outDir, $"report.{format}.txt");
            using var stdoutOut = new StringWriter();
            using var stderrOut = new StringWriter();
            int failCode = await ShieldCliApp.RunAsync(
                ["scan", tempRoot, "--format", format, "--out", outFile, "--fail-on", "p0"],
                stdoutOut,
                stderrOut);

            Assert.Equal(1, failCode);
            Assert.True(File.Exists(outFile));
            AssertContainsDeclarations(stdoutOut.ToString());
            string fileText = await File.ReadAllTextAsync(outFile);
            AssertContainsDeclarations(fileText);

            // Second write to same --out without --overwrite-report must fail with exit code 2
            using var stdoutDup = new StringWriter();
            using var stderrDup = new StringWriter();
            int dupCode = await ShieldCliApp.RunAsync(
                ["scan", tempRoot, "--format", format, "--out", outFile],
                stdoutDup,
                stderrDup);
            Assert.Equal(2, dupCode);
            AssertContainsDeclarations(stderrDup.ToString());

            // Writing --out inside scanned directory must fail with exit code 2
            string insideOut = Path.Combine(tempRoot, "inside.txt");
            using var stdoutIn = new StringWriter();
            using var stderrIn = new StringWriter();
            int insideCode = await ShieldCliApp.RunAsync(
                ["scan", tempRoot, "--out", insideOut],
                stdoutIn,
                stderrIn);
            Assert.Equal(2, insideCode);
            Assert.False(File.Exists(insideOut));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
            Directory.Delete(outDir, recursive: true);
        }
    }

    [Fact]
    public async Task Cli_Probe_SshLoopback_CapturesKexAndEnforcesFailOn()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task serverTask = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(serverCts.Token);
            await using NetworkStream ns = client.GetStream();
            await ns.WriteAsync("SSH-2.0-OpenSSH_8.9p1\r\n"u8.ToArray(), serverCts.Token);
            await ns.FlushAsync(serverCts.Token);

            // Read the client's SSH-2.0 banner before sending SSH_MSG_KEXINIT and closing
            // so Windows loopback does not emit a TCP RST while client bytes are unread.
            byte[] rx = new byte[256];
            _ = await ns.ReadAsync(rx, serverCts.Token);

            // Build minimal SSH_MSG_KEXINIT with classical-only KEX
            byte[] kexInit = BuildSshKexInit("curve25519-sha256,diffie-hellman-group14-sha1");
            await ns.WriteAsync(kexInit, serverCts.Token);
            await ns.FlushAsync(serverCts.Token);
            client.Client.Shutdown(SocketShutdown.Send);

            while (await ns.ReadAsync(rx, serverCts.Token) > 0)
            {
            }
        }, serverCts.Token);

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        int code = await ShieldCliApp.RunAsync(
            ["probe", "--ssh", $"127.0.0.1:{port}", "--timeout-ms", "3000", "--format", "sarif", "--fail-on", "p0"],
            stdout,
            stderr);

        await serverTask;

        Assert.Equal(1, code);
        string sarif = stdout.ToString();
        AssertContainsDeclarations(sarif);
        using var doc = JsonDocument.Parse(sarif);
        Assert.Equal("2.1.0", doc.RootElement.GetProperty("version").GetString());
    }

    [Fact]
    public async Task Cli_InvalidArguments_ReturnsTwoWithDeclarations()
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int code = await ShieldCliApp.RunAsync(["unknown-cmd"], stdout, stderr);
        Assert.Equal(2, code);
        AssertContainsDeclarations(stderr.ToString());

        using var stdout2 = new StringWriter();
        using var stderr2 = new StringWriter();
        int code2 = await ShieldCliApp.RunAsync(["probe", "--tls", "127.0.0.1", "--ssh", "127.0.0.1"], stdout2, stderr2);
        Assert.Equal(2, code2);
        AssertContainsDeclarations(stderr2.ToString());
    }

    [Fact]
    public async Task Cli_SupportsEqualsOptions_EndOfOptionsMarker_DiscoverSystem_AndHtmlJsonFormats()
    {
        string tempRoot = Directory.CreateTempSubdirectory("glacier_shield_cli_opts_").FullName;
        string outDir = Directory.CreateTempSubdirectory("glacier_shield_cli_opts_out_").FullName;
        try
        {
            string dashFile = Path.Combine(tempRoot, "-leading-dash.cs");
            await File.WriteAllTextAsync(dashFile, "var h = MD5.Create();");

            // --option=value and -- end-of-options separator
            string outSarif = Path.Combine(outDir, "out.sarif");
            using var stdout = new StringWriter();
            using var stderr = new StringWriter();
            int code = await ShieldCliApp.RunAsync(
                ["scan", "--format=sarif", $"--out={outSarif}", "--fail-on=p0", "--", dashFile],
                stdout,
                stderr);
            Assert.Equal(1, code);
            Assert.True(File.Exists(outSarif));

            // --format=json and --format=html accepted cleanly
            using var stdoutJson = new StringWriter();
            using var stderrJson = new StringWriter();
            int jsonCode = await ShieldCliApp.RunAsync(["recommend", "--format=json"], stdoutJson, stderrJson);
            Assert.Equal(0, jsonCode);
            AssertContainsDeclarations(stdoutJson.ToString());

            using var stdoutHtml = new StringWriter();
            using var stderrHtml = new StringWriter();
            int htmlCode = await ShieldCliApp.RunAsync(["recommend", "--format=html"], stdoutHtml, stderrHtml);
            Assert.Equal(0, htmlCode);
            AssertContainsDeclarations(stdoutHtml.ToString());

            // --discover-system runs read-only without crashing
            using var stdoutSys = new StringWriter();
            using var stderrSys = new StringWriter();
            int sysCode = await ShieldCliApp.RunAsync(["scan", "--discover-system", "--max-files=5"], stdoutSys, stderrSys);
            Assert.Equal(0, sysCode);
            AssertContainsDeclarations(stdoutSys.ToString());
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
            Directory.Delete(outDir, recursive: true);
        }
    }

    private static byte[] BuildSshKexInit(string kexAlgorithms)
    {
        using var payload = new MemoryStream();
        payload.WriteByte(20); // SSH_MSG_KEXINIT
        payload.Write(new byte[16]); // cookie

        string[] lists =
        [
            kexAlgorithms,
            "ssh-ed25519",
            "aes256-gcm@openssh.com",
            "aes256-gcm@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-256",
            "none",
            "none",
            "",
            ""
        ];

        foreach (string list in lists)
        {
            byte[] b = Encoding.ASCII.GetBytes(list);
            byte[] lenBe = new byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(lenBe, (uint)b.Length);
            payload.Write(lenBe);
            payload.Write(b);
        }

        payload.WriteByte(0); // first_kex_packet_follows
        payload.Write(new byte[4]); // reserved

        byte[] pBytes = payload.ToArray();
        int paddingLen = 8 - ((4 + 1 + pBytes.Length) % 8);
        if (paddingLen < 4) paddingLen += 8;

        int packetLen = 1 + pBytes.Length + paddingLen;
        byte[] packet = new byte[4 + packetLen];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(0, 4), (uint)packetLen);
        packet[4] = (byte)paddingLen;
        Buffer.BlockCopy(pBytes, 0, packet, 5, pBytes.Length);
        return packet;
    }

    [Fact]
    public async Task Cli_Report_RequiresTargets_RejectsSshSni_AndRejectsOutInsideAnyScanTarget()
    {
        using var stdout1 = new StringWriter();
        using var stderr1 = new StringWriter();
        int noTargetCode = await ShieldCliApp.RunAsync(["report"], stdout1, stderr1);
        Assert.Equal(2, noTargetCode);
        AssertContainsDeclarations(stderr1.ToString());

        using var stdout2 = new StringWriter();
        using var stderr2 = new StringWriter();
        int badSshCode = await ShieldCliApp.RunAsync(["report", "--ssh", "127.0.0.1:22@badhost"], stdout2, stderr2);
        Assert.Equal(2, badSshCode);
        AssertContainsDeclarations(stderr2.ToString());

        string repo1 = Directory.CreateTempSubdirectory("glacier_shield_rpt_r1_").FullName;
        string repo2 = Directory.CreateTempSubdirectory("glacier_shield_rpt_r2_").FullName;
        try
        {
            await File.WriteAllTextAsync(Path.Combine(repo1, "a.cs"), "var h = MD5.Create();");
            await File.WriteAllTextAsync(Path.Combine(repo2, "b.cs"), "var h = SHA1.Create();");

            string insideRepo2 = Path.Combine(repo2, "report.md");
            using var stdout3 = new StringWriter();
            using var stderr3 = new StringWriter();
            int insideCode = await ShieldCliApp.RunAsync(
                ["report", "--scan", repo1, "--scan", repo2, "--format", "markdown", "--out", insideRepo2],
                stdout3,
                stderr3);
            Assert.Equal(2, insideCode);
            Assert.False(File.Exists(insideRepo2));
            AssertContainsDeclarations(stderr3.ToString());
        }
        finally
        {
            Directory.Delete(repo1, recursive: true);
            Directory.Delete(repo2, recursive: true);
        }
    }

    [Fact]
    public async Task Cli_Report_MultiScanAndTlsSshLoopback_GeneratesMarkdownAndCbomWithFailOnExitCode()
    {
        string repo1 = Directory.CreateTempSubdirectory("glacier_shield_multi_r1_").FullName;
        string repo2 = Directory.CreateTempSubdirectory("glacier_shield_multi_r2_").FullName;
        string outDir = Directory.CreateTempSubdirectory("glacier_shield_multi_out_").FullName;

        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=sni-cli.local", ecdsa, HashAlgorithmName.SHA256);
        using X509Certificate2 ephemeralCert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
        using X509Certificate2 cert = X509CertificateLoader.LoadPkcs12(
            ephemeralCert.Export(X509ContentType.Pkcs12),
            ReadOnlySpan<char>.Empty);

        using var tlsListener = new TcpListener(IPAddress.Loopback, 0);
        tlsListener.Start();
        int tlsPort = ((IPEndPoint)tlsListener.LocalEndpoint).Port;

        using var sshListener = new TcpListener(IPAddress.Loopback, 0);
        sshListener.Start();
        int sshPort = ((IPEndPoint)sshListener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task tlsServer = Task.Run(async () =>
        {
            using (TcpClient c1 = await tlsListener.AcceptTcpClientAsync(cts.Token))
            using (var ssl1 = new SslStream(c1.GetStream(), false))
            {
                await ssl1.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12
                });
            }

            using (TcpClient c2 = await tlsListener.AcceptTcpClientAsync(cts.Token))
            await using (NetworkStream ns = c2.GetStream())
            {
                byte[] rx = new byte[2048];
                _ = await ns.ReadAsync(rx, cts.Token);
                await ns.WriteAsync(BuildTls13HelloRetryRequest(0x11EC), cts.Token);
                await ns.FlushAsync(cts.Token);
            }

            using (TcpClient c3 = await tlsListener.AcceptTcpClientAsync(cts.Token))
            using (var ssl3 = new SslStream(c3.GetStream(), false))
            {
                await ssl3.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12
                });
            }
        }, cts.Token);

        Task sshServer = Task.Run(async () =>
        {
            using TcpClient client = await sshListener.AcceptTcpClientAsync(cts.Token);
            await using NetworkStream ns = client.GetStream();
            await ns.WriteAsync("SSH-2.0-OpenSSH_10.2\r\n"u8.ToArray(), cts.Token);
            await ns.FlushAsync(cts.Token);
            byte[] rx = new byte[256];
            _ = await ns.ReadAsync(rx, cts.Token);
            byte[] kexInit = BuildSshKexInit("mlkem768x25519-sha256", "hmac-sha1-etm@openssh.com");
            await ns.WriteAsync(kexInit, cts.Token);
            await ns.FlushAsync(cts.Token);
            client.Client.Shutdown(SocketShutdown.Send);
            while (await ns.ReadAsync(rx, cts.Token) > 0)
            {
            }
        }, cts.Token);

        try
        {
            await File.WriteAllTextAsync(Path.Combine(repo1, "Legacy.cs"), "var h = MD5.Create();");
            await File.WriteAllTextAsync(Path.Combine(repo2, "Modern.cs"), "var x = \"HybridKem.MlKem1024Hqc256\";");

            string outMd = Path.Combine(outDir, "consolidated.md");
            using var stdout = new StringWriter();
            using var stderr = new StringWriter();
            int code = await ShieldCliApp.RunAsync(
                [
                    "report",
                    "--scan", repo1,
                    "--scan", repo2,
                    "--tls", $"127.0.0.1:{tlsPort}@sni-cli.local",
                    "--ssh", $"127.0.0.1:{sshPort}",
                    "--check-tls12-fallback",
                    "--timeout-ms", "5000",
                    "--format", "markdown",
                    "--out", outMd,
                    "--fail-on", "p0"
                ],
                stdout,
                stderr,
                cts.Token);

            await Task.WhenAll(tlsServer, sshServer);

            Assert.Equal(1, code);
            Assert.True(File.Exists(outMd));
            AssertContainsDeclarations(stdout.ToString());
            string md = await File.ReadAllTextAsync(outMd);
            AssertContainsDeclarations(md);
            Assert.Contains("## Executive Summary", md, StringComparison.Ordinal);
            Assert.Contains("SNI=sni-cli.local", md, StringComparison.Ordinal);
            Assert.Contains("X25519MLKEM768", md, StringComparison.Ordinal);
            Assert.Contains("REC-P0-SSH-WEAK-CIPHER-MAC", md, StringComparison.Ordinal);
            Assert.Contains("REC-P1-TLS-DISABLE-TLS12-FALLBACK", md, StringComparison.Ordinal);
            Assert.DoesNotContain("REC-P1-TLS-HYBRID-KEX-NGINX", md, StringComparison.Ordinal);

            // Also verify --format cbom stdout output parses cleanly
            using var stdoutCbom = new StringWriter();
            using var stderrCbom = new StringWriter();
            int cbomCode = await ShieldCliApp.RunAsync(
                ["report", "--scan", repo1, "--scan", repo2, "--format", "cbom"],
                stdoutCbom,
                stderrCbom,
                cts.Token);
            Assert.Equal(0, cbomCode);
            using var doc = JsonDocument.Parse(stdoutCbom.ToString());
            Assert.Equal("CycloneDX", doc.RootElement.GetProperty("bomFormat").GetString());
        }
        finally
        {
            Directory.Delete(repo1, recursive: true);
            Directory.Delete(repo2, recursive: true);
            Directory.Delete(outDir, recursive: true);
        }
    }

    private static byte[] BuildSshKexInit(string kexAlgorithms, string macAlgorithms)
    {
        using var payload = new MemoryStream();
        payload.WriteByte(20);
        payload.Write(new byte[16]);

        string[] lists =
        [
            kexAlgorithms,
            "ssh-ed25519",
            "aes256-gcm@openssh.com",
            "aes256-gcm@openssh.com",
            macAlgorithms,
            macAlgorithms,
            "none",
            "none",
            "",
            ""
        ];

        foreach (string list in lists)
        {
            byte[] b = Encoding.ASCII.GetBytes(list);
            byte[] lenBe = new byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(lenBe, (uint)b.Length);
            payload.Write(lenBe);
            payload.Write(b);
        }

        payload.WriteByte(0);
        payload.Write(new byte[4]);

        byte[] pBytes = payload.ToArray();
        int paddingLen = 8 - ((4 + 1 + pBytes.Length) % 8);
        if (paddingLen < 4) paddingLen += 8;

        int packetLen = 1 + pBytes.Length + paddingLen;
        byte[] packet = new byte[4 + packetLen];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(0, 4), (uint)packetLen);
        packet[4] = (byte)paddingLen;
        Buffer.BlockCopy(pBytes, 0, packet, 5, pBytes.Length);
        return packet;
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
        body.Write([0x03, 0x03]);
        body.Write(hrrMagic);
        body.WriteByte(0);
        body.Write([0x13, 0x02]);
        body.WriteByte(0);

        Span<byte> ext = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(ext.Slice(0, 2), 6);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(ext.Slice(2, 2), 0x0033);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(ext.Slice(4, 2), 2);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(ext.Slice(6, 2), selectedGroup);
        body.Write(ext);

        byte[] b = body.ToArray();
        byte[] rec = new byte[5 + 4 + b.Length];
        rec[0] = 0x16;
        rec[1] = 0x03;
        rec[2] = 0x03;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(3, 2), (ushort)(4 + b.Length));
        rec[5] = 0x02;
        rec[6] = 0;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(7, 2), (ushort)b.Length);
        b.CopyTo(rec, 9);
        return rec;
    }
}
