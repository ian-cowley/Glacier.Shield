namespace Glacier.Shield.Tests.Core;

using System;
using System.Buffers.Binary;
using System.Formats.Asn1;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Recommendations;
using Glacier.Shield.Core.Reporting;
using Glacier.Shield.Core.Scanning;
using Xunit;

public sealed class ShieldScannerTests
{
    [Fact]
    public void Scan_DetectsCertsKeysConfigsAndSource_WithZeroPrivateKeyOrSecretLeakage_AndZeroFileMutations()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldScanTests_" + Guid.NewGuid().ToString("N"));
        string gitSkipDir = Path.Combine(tempRoot, ".git");
        string objSkipDir = Path.Combine(tempRoot, "obj");
        Directory.CreateDirectory(tempRoot);
        Directory.CreateDirectory(gitSkipDir);
        Directory.CreateDirectory(objSkipDir);

        try
        {
            // 1. Real RSA-2048 cert + unencrypted PKCS#8 private key in PEM (ReadOnly target!)
            using RSA rsa = RSA.Create(2048);
            var certReq = new CertificateRequest("CN=glacier-test.local", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using X509Certificate2 cert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

            string certPath = Path.Combine(tempRoot, "server.crt");
            string keyPath = Path.Combine(tempRoot, "server.key");
            string certPem = cert.ExportCertificatePem();
            string keyPem = rsa.ExportPkcs8PrivateKeyPem();
            string keyBodyUniqueToken = keyPem.Split('\n')[1].Trim()[..24];

            File.WriteAllText(certPath, certPem);
            File.WriteAllText(keyPath, keyPem);
            File.SetAttributes(keyPath, FileAttributes.ReadOnly);
            DateTime keyMtimeBefore = File.GetLastWriteTimeUtc(keyPath);
            byte[] keyHashBefore = SHA256.HashData(File.ReadAllBytes(keyPath));

            // 2. Config files (OpenSSH + Nginx + appsettings.json with dummy secret that MUST NEVER appear)
            string sshdPath = Path.Combine(tempRoot, "sshd_config");
            File.WriteAllText(sshdPath, "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n");

            string nginxPath = Path.Combine(tempRoot, "nginx.conf");
            File.WriteAllText(nginxPath, "ssl_protocols TLSv1.2 TLSv1.3;\nssl_conf_command Groups X25519MLKEM768:X25519;\n");

            const string dummySecretSentinel = "DO_NOT_LEAK_DUMMY_API_TOKEN_987654";
            string appSettingsPath = Path.Combine(tempRoot, "appsettings.json");
            File.WriteAllText(appSettingsPath, $$"""
            {
              "Kestrel": { "SslProtocols": "Tls12" },
              "Auth": { "ApiKey": "{{dummySecretSentinel}}" }
            }
            """);

            // 3. C# source files (broken MD5 + PQC MlKem1024Hqc256)
            string csPath = Path.Combine(tempRoot, "CryptoSample.cs");
            File.WriteAllText(csPath, """
            using System.Security.Cryptography;
            public class CryptoSample {
                public byte[] Legacy(byte[] d) => MD5.HashData(d);
                public string Modern() => "HybridKem.MlKem1024Hqc256";
            }
            """);

            // 4. Skipped .git / obj artifacts and oversized file
            File.WriteAllText(Path.Combine(gitSkipDir, "ignored.cs"), "MD5.HashData(x);");
            File.WriteAllText(Path.Combine(objSkipDir, "ignored.cs"), "MD5.HashData(x);");
            string bigPath = Path.Combine(tempRoot, "huge.cs");
            File.WriteAllBytes(bigPath, new byte[4096]);

            ScanReport report = ShieldScanner.Scan([tempRoot], new ScanOptions { MaxFileBytes = 2048 });

            // Verify zero mutations on read-only key file
            Assert.Equal(keyMtimeBefore, File.GetLastWriteTimeUtc(keyPath));
            Assert.Equal(keyHashBefore, SHA256.HashData(File.ReadAllBytes(keyPath)));

            // Verify .git / obj skipped and huge.cs recorded as OversizedFile
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.Contains(".git", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(report.Diagnostics, d => d.Code == "OversizedFile" && d.Path == bigPath);

            // Verify detections
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-CERT-CLASSICAL" && f.KeySizeBits == 2048 && f.IsPlaceholderOrTest);
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-KEY-UNENCRYPTED-PKCS8" && f.IsEncrypted == false);
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-CFG-SSH-WEAK-KEX" && f.Priority == MigrationPriority.P0);
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-CFG-TLS-HYBRID-GROUP" && f.QuantumRisk == QuantumRisk.HybridPqc);
            Assert.DoesNotContain(report.Findings, f => f.RuleId == "SHIELD-CFG-TLS-CLASSICAL" && f.TargetPathOrEndpoint == nginxPath);
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-CFG-DOTNET-TLS12" && f.Priority == MigrationPriority.P1);
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-SRC-MD5" && f.Priority == MigrationPriority.P0);
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-SRC-PQC" && f.QuantumRisk == QuantumRisk.HybridPqc);

            // Verify ZERO leakage of private key body or dummy config secret across EVERY output format!
            string pemSentinel = string.Concat("-----BEGIN ", "PRIVATE KEY-----");
            foreach (ReportFormat fmt in Enum.GetValues<ReportFormat>())
            {
                string output = ShieldReportFormatter.FormatScanReport(report, fmt);
                Assert.DoesNotContain(keyBodyUniqueToken, output, StringComparison.Ordinal);
                Assert.DoesNotContain(pemSentinel, output, StringComparison.Ordinal);
                Assert.DoesNotContain(dummySecretSentinel, output, StringComparison.Ordinal);
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                foreach (string f in Directory.GetFiles(tempRoot, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void Scan_EnforcesMaxDepth_AndSkipsSpecialDirectories()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldDepthTests_" + Guid.NewGuid().ToString("N"));
        string level1 = Path.Combine(tempRoot, "a");
        string level2 = Path.Combine(level1, "b");
        string level3 = Path.Combine(level2, "c");
        Directory.CreateDirectory(level3);
        File.WriteAllText(Path.Combine(level3, "deep.cs"), "MD5.HashData(x);");

        try
        {
            ScanReport report = ShieldScanner.Scan([tempRoot], new ScanOptions { MaxDirectoryDepth = 2 });
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("deep.cs", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(report.Diagnostics, d => d.Code == "MaxDepthReached");
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void Scan_SshWeakCipherAndMacConfig_MapsToOpenSshSpecificRecommendation()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldSshCfgTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);

        try
        {
            string sshdPath = Path.Combine(tempRoot, "sshd_config");
            File.WriteAllText(
                sshdPath,
                "Ciphers chacha20-poly1305@openssh.com,aes256-cbc\nMACs umac-64-etm@openssh.com,hmac-sha1-etm@openssh.com\n");

            ScanReport report = ShieldScanner.Scan([tempRoot]);

            CryptoFinding weakCipher = Assert.Single(report.Findings, f => f.RuleId == "SHIELD-CFG-SSH-WEAK-CIPHER");
            CryptoFinding weakMac = Assert.Single(report.Findings, f => f.RuleId == "SHIELD-CFG-SSH-WEAK-MAC");
            Assert.Equal("REC-P0-SSH-WEAK-CIPHER-MAC", weakCipher.RecommendationId);
            Assert.Equal("REC-P0-SSH-WEAK-CIPHER-MAC", weakMac.RecommendationId);
            Assert.Contains(report.Recommendations, r => r.Id == "REC-P0-SSH-WEAK-CIPHER-MAC");
            Assert.DoesNotContain(report.Recommendations, r => r.Id == "REC-P0-BROKEN-HASH-CIPHER");
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void RecommendationEngine_SuppressesNginxHybridKexWhenHybridProbeObservedRegardlessOfOrder()
    {
        var findings = new CryptoFinding[]
        {
            new(
                RuleId: "SHIELD-PROBE-TLS-NON-TLS13",
                Title: "Non-TLS 1.3",
                AssetKind: CryptoAssetKind.ProtocolEndpoint,
                Algorithm: "Tls12",
                QuantumRisk: QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.High,
                Priority: MigrationPriority.P1,
                StandardsMapping: "RFC 8446",
                TargetPathOrEndpoint: "example.com:443",
                LineNumber: null,
                LogicalLocation: "tls://example.com:443",
                CanonicalEvidence: "Negotiated=Tls12",
                RecommendationId: "REC-P1-TLS-HYBRID-KEX-NGINX"),
            new(
                RuleId: "SHIELD-PROBE-TLS-HYBRID-PQC",
                Title: "Hybrid Observed",
                AssetKind: CryptoAssetKind.ProtocolEndpoint,
                Algorithm: "X25519MLKEM768",
                QuantumRisk: QuantumRisk.HybridPqc,
                Severity: CryptoSeverity.Info,
                Priority: MigrationPriority.Info,
                StandardsMapping: "NIST FIPS 203",
                TargetPathOrEndpoint: "example.com:443",
                LineNumber: null,
                LogicalLocation: "tls://example.com:443",
                CanonicalEvidence: "ObservedGroup=X25519MLKEM768",
                RecommendationId: string.Empty)
        };

        IReadOnlyList<RecommendationItem> recs = RecommendationEngine.BuildForFindings(findings);
        Assert.DoesNotContain(recs, r => r.Id == "REC-P1-TLS-HYBRID-KEX-NGINX");
    }

    [Fact]
    public void SourceCodeDetector_IgnoresCommentsDocstringsUrlsProseAndNonTlsVerifyFalse()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldSrcFp_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);

        try
        {
            // C#: //, ///, /* ... */, URLs, log prose, boolean variable, plus string with // inside URL
            File.WriteAllText(Path.Combine(tempRoot, "CommentsAndLogs.cs"), """
            /// <summary>Migrated away from MD5.Create(), RC4, and ML-KEM-768 notes.</summary>
            public static class CommentsAndLogs
            {
                // RSA.Create(1024) and SHA1.Create() disabled
                /*
                 * DES.Create();
                 * DiffieHellman.Create();
                 * TODO: migrate to liboqs
                 */
                public static void Log()
                {
                    bool rc4 = false;
                    string url = "https://csrc.nist.gov/projects/post-quantum-cryptography/secp256r1";
                    Console.WriteLine("RC4 and TLSv1.0 are deprecated and prohibited.");
                    throw new NotSupportedException("RSA.Create(1024) and PKCS1v15 are not supported.");
                }

                public static byte[] Clean(byte[] data) => System.Security.Cryptography.SHA256.HashData(data); // replaces MD5.HashData
            }
            """);

            // Python: # comments, standalone """...""" docstring, and def check(verify=False)
            File.WriteAllText(Path.Combine(tempRoot, "clean_module.py"), """"
            """
            Legacy note: hashlib.md5 and hashlib.sha1 are prohibited here.
            Also mentions ML-KEM and pqcrypto in documentation.
            """
            # requests.get("https://example.com", verify=False)
            def verify_signature(payload, verify=False):
                msg = "Do not use AES-128 or RC4 in this service"
                return verify
            """");

            // PowerShell: # and <# ... #>
            File.WriteAllText(Path.Combine(tempRoot, "clean.ps1"), """
            <#
              MD5.Create() and TLSv1.0 are deprecated
            #>
            # Write-Host "RC4 disabled"
            Write-Host "Using SHA-256 and TLS 1.3"
            """);

            // SQL and Lua comments
            File.WriteAllText(Path.Combine(tempRoot, "schema.sql"), "-- MD5.Create() and RC4 legacy note\n/* TLSv1.0 SSLv3 */\nSELECT 1;\n");
            File.WriteAllText(Path.Combine(tempRoot, "script.lua"), "--[[ hashlib.md5 RC4 RSA.Create(1024) ]]\n-- Ed25519\nlocal x = 1\n");

            // .csproj XML comments and .txt prose
            File.WriteAllText(Path.Combine(tempRoot, "App.csproj"), "<Project><!-- MD5.Create() RSA.Create(1024) --><PropertyGroup /></Project>");
            File.WriteAllText(Path.Combine(tempRoot, "README.txt"), "Never use MD5.Create(), RC4, TLSv1.0, or DiffieHellman. Prefer ML-KEM-768.");

            ScanReport report = ShieldScanner.Scan([tempRoot]);
            Assert.Empty(report.Findings);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void SourceCodeDetector_DetectsMultilineCallsUtf16BomDsaAndGoPkcs1WithoutDuplicates()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldSrcPos_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);

        try
        {
            // Multi-line Java call
            File.WriteAllText(Path.Combine(tempRoot, "HashUtil.java"), """
            import java.security.MessageDigest;
            public class HashUtil {
                public void run() throws Exception {
                    MessageDigest.getInstance(
                        "MD5");
                }
            }
            """);

            // Go PKCS1v15 + crypto/dsa + crypto/mlkem
            File.WriteAllText(Path.Combine(tempRoot, "crypto_ops.go"), """
            package main
            import (
                "crypto/dsa"
                "crypto/mlkem"
                "crypto/rsa"
            )
            func f() {
                _ = rsa.EncryptPKCS1v15
            }
            """);

            // C# RSA.Create(1024) should emit ONLY P0 SHIELD-SRC-RSA-WEAK (not duplicate P1 SHIELD-SRC-RSA),
            // and X25519MLKEM768 should emit ONLY SHIELD-SRC-PQC (not SHIELD-SRC-ECC).
            File.WriteAllText(Path.Combine(tempRoot, "WeakAndHybrid.cs"), """
            using System.Security.Cryptography;
            public class WeakAndHybrid {
                public RSA Bad() => RSA.Create(1024);
                public string Hybrid() => "X25519MLKEM768";
            }
            """);

            // UTF-16LE BOM file must NOT be skipped as binary
            string utf16Path = Path.Combine(tempRoot, "Utf16Sample.cs");
            File.WriteAllText(utf16Path, "public class U { public void M() => System.Security.Cryptography.SHA1.Create(); }", Encoding.Unicode);

            // Python real requests verify=False
            File.WriteAllText(Path.Combine(tempRoot, "client.py"), "import requests\nr = requests.get('https://example.com', verify=False)\n");

            ScanReport report = ShieldScanner.Scan([tempRoot]);

            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-SRC-MD5" && f.TargetPathOrEndpoint.EndsWith("HashUtil.java", StringComparison.Ordinal) && f.LineNumber == 4);
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-SRC-DSA" && f.Priority == MigrationPriority.P0 && f.QuantumRisk == QuantumRisk.BrokenClassical);
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-SRC-RSA-WEAK" && f.TargetPathOrEndpoint.EndsWith("crypto_ops.go", StringComparison.Ordinal));
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-SRC-PQC" && f.TargetPathOrEndpoint.EndsWith("crypto_ops.go", StringComparison.Ordinal));

            Assert.Single(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("WeakAndHybrid.cs", StringComparison.Ordinal) && f.RuleId == "SHIELD-SRC-RSA-WEAK");
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("WeakAndHybrid.cs", StringComparison.Ordinal) && f.RuleId == "SHIELD-SRC-RSA");
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("WeakAndHybrid.cs", StringComparison.Ordinal) && f.RuleId == "SHIELD-SRC-ECC");
            Assert.Contains(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("WeakAndHybrid.cs", StringComparison.Ordinal) && f.RuleId == "SHIELD-SRC-PQC");

            Assert.Contains(report.Findings, f => f.TargetPathOrEndpoint == utf16Path && f.RuleId == "SHIELD-SRC-SHA1");
            Assert.Contains(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("client.py", StringComparison.Ordinal) && f.RuleId == "SHIELD-SRC-TLS-BYPASS");
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void ConfigDetector_HandlesNegationsInlineCommentsXmlJsoncCaddyOpenSslAndYamlAccurately()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldCfgFp_" + Guid.NewGuid().ToString("N"));
        string sshDropIn = Path.Combine(tempRoot, "sshd_config.d");
        Directory.CreateDirectory(sshDropIn);

        try
        {
            // OpenSSH drop-in with '-' negations and inline '#' comments -> 0 FPs, plus positive hybrid KEX
            File.WriteAllText(Path.Combine(sshDropIn, "99-hardening.conf"), """
            KexAlgorithms -diffie-hellman-group14-sha1,diffie-hellman-group1-sha1 # removed SHA-1
            KexAlgorithms mlkem768x25519-sha256 # dropped diffie-hellman-group14-sha1
            Ciphers -3des-cbc,aes256-cbc # removed CBC
            MACs -hmac-sha1,umac-64@openssh.com
            HostKeyAlgorithms -ssh-rsa,ssh-dss
            CASignatureAlgorithms ssh-rsa
            """);

            // Apache apache2.conf with '-' protocol exclusions and '!' cipher exclusions -> 0 FPs
            File.WriteAllText(Path.Combine(tempRoot, "apache2.conf"), """
            SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1
            SSLCipherSuite HIGH:!aNULL:!MD5:!RC4:!3DES:!EXP-RC4-MD5
            """);

            // HAProxy with no-sslv3 / !RC4 and inline comments -> 0 FPs
            File.WriteAllText(Path.Combine(tempRoot, "haproxy.cfg"), """
            global
                ssl-default-bind-options no-sslv3 no-tlsv10 no-tlsv11 # no TLSv1.0
                ssl-default-bind-ciphers ECDHE+AESGCM:!RC4:!3DES:!MD5
            """);

            // Caddy with HTTP servers { protocols h1 h2 h3 } -> 0 FPs, plus tls { curves x25519mlkem768 }
            File.WriteAllText(Path.Combine(tempRoot, "Caddyfile"), """
            {
                servers {
                    protocols h1 h2 h3
                }
            }
            example.com {
                tls {
                    protocols tls1.3
                    curves x25519mlkem768 x25519
                }
            }
            """);

            // Nginx with classical-only ssl_conf_command Groups -> MUST emit P1 SHIELD-CFG-TLS-CLASSICAL
            string nginxClassical = Path.Combine(tempRoot, "nginx.conf");
            File.WriteAllText(nginxClassical, "ssl_protocols TLSv1.3;\nssl_conf_command Groups X25519:prime256v1;\n");

            // JSONC appsettings.json with comments, "TLS 1.3", non-TLS minVersion, and multiline array Tls12
            string appSettings = Path.Combine(tempRoot, "appsettings.json");
            File.WriteAllText(appSettings, """
            {
              // "SslProtocols": "Tls"
              /*
                "SslProtocols": "Tls11"
              */
              "Api": { "minVersion": "1.0" },
              "KestrelA": { "tlsMinVersion": "TLS 1.3" }, // replaced Tls
              "KestrelB": {
                "SslProtocols": [
                  "Tls12"
                ]
              }
            }
            """);

            // web.config XML comment must be ignored
            File.WriteAllText(Path.Combine(tempRoot, "web.config"), """
            <configuration>
              <!-- <add key="SslProtocols" value="Tls11" /> -->
            </configuration>
            """);

            // openssl.cnf with ';' comments, MinProtocol TLSv1.0 (P0), and Groups X25519MLKEM768 (Info)
            File.WriteAllText(Path.Combine(tempRoot, "openssl.cnf"), """
            ; MinProtocol = SSLv3
            [ssl_sect]
            MinProtocol = TLSv1.0
            Groups = X25519MLKEM768:X25519
            """);

            // YAML Kubernetes manifest with comment vs active VersionTLS10
            File.WriteAllText(Path.Combine(tempRoot, "tls-options.yaml"), """
            # minVersion: VersionTLS10
            spec:
              minVersion: VersionTLS10
            """);

            ScanReport report = ShieldScanner.Scan([tempRoot]);

            // OpenSSH hardening assertions
            Assert.DoesNotContain(report.Findings, f => f.RuleId is "SHIELD-CFG-SSH-WEAK-KEX" or "SHIELD-CFG-SSH-WEAK-CIPHER" or "SHIELD-CFG-SSH-WEAK-MAC");
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-CFG-SSH-HYBRID-KEX");
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-CFG-SSH-LEGACY-SIG" && f.CanonicalEvidence.Contains("CASignatureAlgorithms", StringComparison.Ordinal));

            // Apache, HAProxy, web.config clean
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("apache2.conf", StringComparison.Ordinal) && f.Priority == MigrationPriority.P0);
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("haproxy.cfg", StringComparison.Ordinal) && f.Priority == MigrationPriority.P0);
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("web.config", StringComparison.Ordinal));

            // Caddy HTTP protocols ignored, hybrid curves recorded without P1 false positive
            Assert.Contains(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("Caddyfile", StringComparison.Ordinal) && f.RuleId == "SHIELD-CFG-TLS-HYBRID-GROUP");
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("Caddyfile", StringComparison.Ordinal) && f.RuleId == "SHIELD-CFG-TLS-CLASSICAL");

            // Nginx classical-only Groups detected
            Assert.Contains(report.Findings, f => f.TargetPathOrEndpoint == nginxClassical && f.RuleId == "SHIELD-CFG-TLS-CLASSICAL");

            // appsettings.json: no P0 from comments / "TLS 1.3" / Api.minVersion, and multiline Tls12 detected
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint == appSettings && f.RuleId == "SHIELD-CFG-DOTNET-LEGACY-TLS");
            Assert.Contains(report.Findings, f => f.TargetPathOrEndpoint == appSettings && f.RuleId == "SHIELD-CFG-DOTNET-TLS12");

            // openssl.cnf & YAML
            Assert.Contains(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("openssl.cnf", StringComparison.Ordinal) && f.RuleId == "SHIELD-CFG-TLS-LEGACY-PROTO");
            Assert.Contains(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("openssl.cnf", StringComparison.Ordinal) && f.RuleId == "SHIELD-CFG-TLS-HYBRID-GROUP");
            Assert.Single(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("tls-options.yaml", StringComparison.Ordinal) && f.RuleId == "SHIELD-CFG-TLS-LEGACY-PROTO");
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void CertificateAndKeyDetector_HandlesTextPfxSshOptionsRevokedEd25519CertsAndExpiry()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldCertEdge_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);

        try
        {
            // 1. Text file with .pfx extension starting with '0' (0x30) must NOT false-positive as PKCS#12
            File.WriteAllText(Path.Combine(tempRoot, "not_a_keystore.pfx"), "0000-placeholder-text-file");

            // 2. .pub file with prose mentioning ssh-rsa but no valid Base64 key blob -> 0 FPs
            File.WriteAllText(Path.Combine(tempRoot, "notes.pub"), "Never use ssh-rsa or ssh-dss in production.\n");

            // 3. Valid ssh-ed25519 key blob used in authorized_keys with quoted ssh-rsa in command="..."
            byte[] validEd25519Blob = BuildSshEd25519PublicKeyBlob();
            string ed25519B64 = Convert.ToBase64String(validEd25519Blob);
            File.WriteAllText(
                Path.Combine(tempRoot, "authorized_keys"),
                $"command=\"echo ssh-rsa test\",no-pty ssh-ed25519 {ed25519B64} deploy@glacier\n");

            // 4. known_hosts with @revoked ssh-dss -> MUST be skipped
            byte[] validDssBlob = BuildSshMinimalKeyBlob("ssh-dss");
            File.WriteAllText(
                Path.Combine(tempRoot, "known_hosts"),
                $"@revoked old.example.com ssh-dss {Convert.ToBase64String(validDssBlob)}\n");

            // 5. Commented-out PEM EC private key -> MUST be skipped
            string ecCommentHeader = string.Concat("# -----BEGIN ", "EC PRIVATE KEY-----");
            string ecCommentFooter = string.Concat("# -----END ", "EC PRIVATE KEY-----");
            File.WriteAllText(
                Path.Combine(tempRoot, "commented.pem"),
                $"{ecCommentHeader}\n# MHcCAQEEIA==\n{ecCommentFooter}\n");

            // 6. Unencrypted PKCS#8 RSA-1024 key -> KeySizeBits == 1024 and BrokenClassical
            using RSA rsa1024 = RSA.Create(1024);
            File.WriteAllText(Path.Combine(tempRoot, "weak1024.key"), rsa1024.ExportPkcs8PrivateKeyPem());

            // 7. Expired localhost certificate -> IsExpired == true and IsPlaceholderOrTest == true
            var expReq = new CertificateRequest("CN=localhost", rsa1024, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using X509Certificate2 expCert = expReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(-1));
            File.WriteAllText(Path.Combine(tempRoot, "expired.crt"), expCert.ExportCertificatePem());

            // 8. Ed25519 X.509 certificate (OID 1.3.101.112) -> SHIELD-CERT-CLASSICAL (High / P1), NOT Unknown
            byte[] edCertDer = BuildMinimalEd25519DerCertificate();
            File.WriteAllBytes(Path.Combine(tempRoot, "ed25519.cer"), edCertDer);

            ScanReport report = ShieldScanner.Scan([tempRoot]);

            Assert.DoesNotContain(report.Findings, f => f.RuleId == "SHIELD-KEYSTORE-PKCS12");
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("notes.pub", StringComparison.Ordinal));
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("known_hosts", StringComparison.Ordinal));
            Assert.DoesNotContain(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("commented.pem", StringComparison.Ordinal));

            CryptoFinding authKey = Assert.Single(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("authorized_keys", StringComparison.Ordinal));
            Assert.Equal("SHIELD-SSHPUB-CLASSICAL", authKey.RuleId);
            Assert.Contains("ssh-ed25519", authKey.Algorithm, StringComparison.Ordinal);
            Assert.Equal("REC-P1-SSH-AUTH-KEYS", authKey.RecommendationId);

            CryptoFinding weakPkcs8 = Assert.Single(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("weak1024.key", StringComparison.Ordinal));
            Assert.Equal(1024, weakPkcs8.KeySizeBits);
            Assert.Equal(QuantumRisk.BrokenClassical, weakPkcs8.QuantumRisk);

            CryptoFinding expFinding = Assert.Single(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("expired.crt", StringComparison.Ordinal));
            Assert.True(expFinding.IsExpired);
            Assert.True(expFinding.IsPlaceholderOrTest);

            CryptoFinding edCertFinding = Assert.Single(report.Findings, f => f.TargetPathOrEndpoint.EndsWith("ed25519.cer", StringComparison.Ordinal));
            Assert.Equal("SHIELD-CERT-CLASSICAL", edCertFinding.RuleId);
            Assert.Equal("Ed25519", edCertFinding.Algorithm);
            Assert.Equal(256, edCertFinding.KeySizeBits);
            Assert.Equal(QuantumRisk.QuantumVulnerable, edCertFinding.QuantumRisk);
            Assert.Equal(MigrationPriority.P1, edCertFinding.Priority);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void Detectors_PreserveExactLineNumbersAcrossLfAndCrlf()
    {
        string lfRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldLf_" + Guid.NewGuid().ToString("N"));
        string crlfRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldCrlf_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(lfRoot);
        Directory.CreateDirectory(crlfRoot);

        try
        {
            using RSA rsa = RSA.Create(2048);
            using X509Certificate2 cert = new CertificateRequest("CN=line-parity.example.com", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

            string pemLf = "# line 1 comment\n# line 2 comment\n" + cert.ExportCertificatePem().Replace("\r\n", "\n", StringComparison.Ordinal);
            string pemCrlf = pemLf.Replace("\n", "\r\n", StringComparison.Ordinal);

            string srcLf = "// header\n/* multi\n   line */\npublic class L {\n    public byte[] H(byte[] d) => System.Security.Cryptography.MD5.HashData(d);\n}\n";
            string srcCrlf = srcLf.Replace("\n", "\r\n", StringComparison.Ordinal);

            string cfgLf = "# comment 1\n# comment 2\n\nssl_protocols TLSv1.0;\n";
            string cfgCrlf = cfgLf.Replace("\n", "\r\n", StringComparison.Ordinal);

            File.WriteAllText(Path.Combine(lfRoot, "bundle.pem"), pemLf);
            File.WriteAllText(Path.Combine(crlfRoot, "bundle.pem"), pemCrlf);
            File.WriteAllText(Path.Combine(lfRoot, "Test.cs"), srcLf);
            File.WriteAllText(Path.Combine(crlfRoot, "Test.cs"), srcCrlf);
            File.WriteAllText(Path.Combine(lfRoot, "nginx.conf"), cfgLf);
            File.WriteAllText(Path.Combine(crlfRoot, "nginx.conf"), cfgCrlf);

            ScanReport lfReport = ShieldScanner.Scan([lfRoot]);
            ScanReport crlfReport = ShieldScanner.Scan([crlfRoot]);

            Assert.Equal(
                lfReport.Findings.Single(f => f.RuleId == "SHIELD-CERT-CLASSICAL").LineNumber,
                crlfReport.Findings.Single(f => f.RuleId == "SHIELD-CERT-CLASSICAL").LineNumber);
            Assert.Equal(3, lfReport.Findings.Single(f => f.RuleId == "SHIELD-CERT-CLASSICAL").LineNumber);

            Assert.Equal(
                lfReport.Findings.Single(f => f.RuleId == "SHIELD-SRC-MD5").LineNumber,
                crlfReport.Findings.Single(f => f.RuleId == "SHIELD-SRC-MD5").LineNumber);
            Assert.Equal(5, lfReport.Findings.Single(f => f.RuleId == "SHIELD-SRC-MD5").LineNumber);

            Assert.Equal(
                lfReport.Findings.Single(f => f.RuleId == "SHIELD-CFG-TLS-LEGACY-PROTO").LineNumber,
                crlfReport.Findings.Single(f => f.RuleId == "SHIELD-CFG-TLS-LEGACY-PROTO").LineNumber);
            Assert.Equal(4, lfReport.Findings.Single(f => f.RuleId == "SHIELD-CFG-TLS-LEGACY-PROTO").LineNumber);
        }
        finally
        {
            Directory.Delete(lfRoot, recursive: true);
            Directory.Delete(crlfRoot, recursive: true);
        }
    }

    [Fact]
    public void ConfigDetector_DoesNotFlagJsonTlsSectionKeyAsLegacyTls()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldJsonKey_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);

        try
        {
            string jsoncPath = Path.Combine(tempRoot, "config.jsonc");
            File.WriteAllText(jsoncPath, """
                {
                  // Legacy "SslProtocols": "Tls" removed
                  "Tls": { "SslProtocols": "Tls12" },
                  "Legacy": { "SslProtocols": "Tls" }
                }
                """);

            ScanReport report = ShieldScanner.Scan([tempRoot]);
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-CFG-DOTNET-TLS12" && f.LineNumber == 3 && f.Priority == MigrationPriority.P1);
            Assert.DoesNotContain(report.Findings, f => f.RuleId == "SHIELD-CFG-DOTNET-LEGACY-TLS" && f.LineNumber == 3);
            Assert.Contains(report.Findings, f => f.RuleId == "SHIELD-CFG-DOTNET-LEGACY-TLS" && f.LineNumber == 4 && f.Priority == MigrationPriority.P0);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    private static byte[] BuildSshEd25519PublicKeyBlob()
    {
        byte[] typeBytes = Encoding.ASCII.GetBytes("ssh-ed25519");
        byte[] keyBytes = new byte[32];
        byte[] blob = new byte[4 + typeBytes.Length + 4 + keyBytes.Length];
        BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(0, 4), (uint)typeBytes.Length);
        typeBytes.CopyTo(blob, 4);
        BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(4 + typeBytes.Length, 4), (uint)keyBytes.Length);
        keyBytes.CopyTo(blob, 8 + typeBytes.Length);
        return blob;
    }

    private static byte[] BuildSshMinimalKeyBlob(string keyType)
    {
        byte[] typeBytes = Encoding.ASCII.GetBytes(keyType);
        byte[] blob = new byte[4 + typeBytes.Length + 4];
        BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(0, 4), (uint)typeBytes.Length);
        typeBytes.CopyTo(blob, 4);
        return blob;
    }

    private static byte[] BuildMinimalEd25519DerCertificate()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) // Certificate
        {
            using (writer.PushSequence()) // TBSCertificate
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    writer.WriteInteger(2); // v3
                }
                writer.WriteInteger(1); // serialNumber
                using (writer.PushSequence()) // signature AlgorithmIdentifier (Ed25519)
                {
                    writer.WriteObjectIdentifier("1.3.101.112");
                }
                using (writer.PushSequence()) // issuer
                {
                    using (writer.PushSetOf())
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("2.5.4.3");
                        writer.WriteCharacterString(UniversalTagNumber.UTF8String, "ed25519-test");
                    }
                }
                using (writer.PushSequence()) // validity
                {
                    writer.WriteUtcTime(DateTimeOffset.UtcNow.AddDays(-1));
                    writer.WriteUtcTime(DateTimeOffset.UtcNow.AddDays(30));
                }
                using (writer.PushSequence()) // subject
                {
                    using (writer.PushSetOf())
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("2.5.4.3");
                        writer.WriteCharacterString(UniversalTagNumber.UTF8String, "ed25519-test");
                    }
                }
                using (writer.PushSequence()) // subjectPublicKeyInfo
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.3.101.112");
                    }
                    writer.WriteBitString(new byte[32]);
                }
            }

            using (writer.PushSequence()) // signatureAlgorithm
            {
                writer.WriteObjectIdentifier("1.3.101.112");
            }
            writer.WriteBitString(new byte[64]); // signatureValue
        }
        return writer.Encode();
    }
}
