namespace Glacier.Shield.Tests.Core;

using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using Glacier.Shield.Cli;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Entropy;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Reporting;
using Glacier.Shield.Core.Serialization;
using Xunit;

public sealed class EntropyTests
{
    private static byte[] GenerateRanduBytes(int byteCount)
    {
        int wordCount = byteCount / 4;
        byte[] buf = new byte[wordCount * 4];
        uint state = 1; // Classic IBM RANDU odd seed
        for (int i = 0; i < wordCount; i++)
        {
            state = (uint)((65539UL * state) & 0x7FFF_FFFFUL);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(i * 4, 4), state);
        }

        return buf;
    }

    private static byte[] GenerateDeterministicSha256Stream(int byteCount, ReadOnlySpan<byte> seedLabel)
    {
        byte[] key = SHA256.HashData(seedLabel);
        byte[] output = new byte[byteCount];
        Span<byte> counterBlock = stackalloc byte[4];
        Span<byte> digest = stackalloc byte[32];
        int produced = 0;
        uint counter = 1;
        while (produced < byteCount)
        {
            BinaryPrimitives.WriteUInt32BigEndian(counterBlock, counter++);
            HMACSHA256.HashData(key, counterBlock, digest);
            int take = Math.Min(32, byteCount - produced);
            digest[..take].CopyTo(output.AsSpan(produced, take));
            produced += take;
        }
        return output;
    }

    /// <summary>
    /// Runs a live CSPRNG statistical test allowing one independent re-draw so CI does not
    /// flake on the irreducible ~0.4% single-draw tail of four independent p >= 0.001 tests.
    /// Broken RNGs fail 100% of both draws immediately.
    /// </summary>
    private static T AssertLivePasses<T>(Func<T> draw, Func<T, bool> passed, Func<T, string> describe, int maxAttempts = 2)
    {
        string lastDiag = string.Empty;
        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            T result = draw();
            if (passed(result))
            {
                return result;
            }
            lastDiag = describe(result);
        }

        Assert.Fail($"Live entropy check failed on all {maxAttempts} independent draws. Last failure: {lastDiag}");
        throw new InvalidOperationException("Unreachable.");
    }

    [Fact]
    public void ShannonMath_MatchesReferenceSpecialFunctionValues()
    {
        Assert.Equal(1.0, ShannonMath.Erfc(0.0), 12);
        Assert.Equal(0.15729920705028513, ShannonMath.Erfc(1.0), 10);
        Assert.Equal(2.209049699858544e-5, ShannonMath.Erfc(3.0), 9);
        Assert.Equal(2.0 - ShannonMath.Erfc(1.0), ShannonMath.Erfc(-1.0), 12);

        // Reference values from PROJECT SHANNON shannon_gauntlet_results.json (SciPy chi2.sf, df=255)
        Assert.InRange(ShannonMath.ChiSquareSurvival(239.0, 255.0), 0.755, 0.758);
        Assert.InRange(ShannonMath.ChiSquareSurvival(389.21, 255.0), 1.19e-7, 1.22e-7);

        // Reference KS survival from PROJECT SHANNON linux_rdrand (n_tri=10922, D=0.00713 -> p=0.6324)
        Assert.InRange(ShannonMath.KolmogorovSurvival(0.00713, 10_922), 0.625, 0.640);

        // Small lambda Jacobi dual branch continuity check
        Assert.InRange(ShannonMath.KolmogorovSurvival(0.003, 10_000), 0.99, 1.0);
        Assert.Equal(0.0, ShannonMath.KolmogorovSurvival(0.9, 1_000));
    }

    [Fact]
    public void Sp80090B_CutoffsMatchExpectedNistBounds()
    {
        // RCT cutoff: C = 1 + ceil(-log2(2^-20) / H)
        Assert.Equal(4, Sp80090BHealthMonitor.ComputeRepetitionCutoff(8.0));
        Assert.Equal(5, Sp80090BHealthMonitor.ComputeRepetitionCutoff(6.0));
        Assert.Equal(21, Sp80090BHealthMonitor.ComputeRepetitionCutoff(1.0));

        // APT cutoffs for B = 1 + Binomial(W - 1, 2^-H) with strict P(B >= C) <= 2^-20:
        // Binary W=1024, H=1 -> C=590 (P=7.05e-7 <= 2^-20; NIST's unconditioned CRITBINOM(W) gives 589)
        var binaryMonitor = new Sp80090BHealthMonitor(
            assumedMinEntropyPerSample: 1.0,
            alpha: Sp80090BHealthMonitor.DefaultAlpha,
            windowSize: Sp80090BHealthMonitor.DefaultBinaryWindowSize,
            isBinaryAlphabet: true);
        Assert.Equal(590, binaryMonitor.AdaptiveCutoff);

        var byteMonitorH8 = new Sp80090BHealthMonitor(assumedMinEntropyPerSample: 8.0);
        Assert.Equal(14, byteMonitorH8.AdaptiveCutoff);

        var byteMonitorH6 = new Sp80090BHealthMonitor(assumedMinEntropyPerSample: 6.0);
        Assert.Equal(26, byteMonitorH6.AdaptiveCutoff);
    }

    [Fact]
    public void Sp80090B_DetectsStuckAndBiasedStreams_AndResetsCleanly()
    {
        var monitor = new Sp80090BHealthMonitor(assumedMinEntropyPerSample: 6.0);
        Assert.Equal(5, monitor.RepetitionCutoff);

        // First 4 identical bytes stay healthy; 5th trips RCT.
        for (int i = 0; i < 4; i++)
        {
            Assert.True(monitor.Update(0x42));
        }

        Assert.False(monitor.Update(0x42));
        Sp80090BHealthResult rctFail = monitor.GetResult();
        Assert.False(rctFail.RepetitionCountPassed);
        Assert.Equal(5, rctFail.MaxRunLength);

        // Reset and test APT failure without ever tripping RCT (alternating 0xAA / 0xBB).
        monitor.Reset();
        byte[] alternating = new byte[512];
        for (int i = 0; i < alternating.Length; i++)
        {
            alternating[i] = (i & 1) == 0 ? (byte)0xAA : (byte)0xBB;
        }

        Assert.False(monitor.Update(alternating));
        Sp80090BHealthResult aptFail = monitor.GetResult();
        Assert.True(aptFail.RepetitionCountPassed);
        Assert.False(aptFail.AdaptiveProportionPassed);
        Assert.Equal(256, aptFail.MaxWindowCount);

        // Binary health test fails stuck-at-1 and passes healthy OS CSPRNG bytes.
        byte[] allOnes = new byte[256];
        Array.Fill(allOnes, (byte)0xFF);
        Assert.False(Sp80090BHealthMonitor.EvaluateBits(allOnes).Passed);

        byte[] random = RandomNumberGenerator.GetBytes(131_072);
        Assert.True(Sp80090BHealthMonitor.EvaluateBytes(random).Passed);
        Assert.True(Sp80090BHealthMonitor.EvaluateBits(random).Passed);
    }

    [Fact]
    public void Gauntlet_OsCsprngPassesAllEightTestsAndHealthChecks()
    {
        // Deterministic single-shot positive control (zero retries).
        byte[] det = GenerateDeterministicSha256Stream(131_072, "glacier-shield-gauntlet-pos-ctrl-v1"u8);
        EntropyAssessmentReport detReport = ShannonEntropyGauntlet.Evaluate(det, "sha256-ctr-ctrl");
        Assert.True(detReport.Verdict == EntropyVerdict.Pass, string.Join("; ", detReport.FailureReasons));
        Assert.Empty(detReport.FailureReasons);

        // Live OS CSPRNG check (2-draw guard eliminates irreducible ~0.4% alpha=0.001 tail flake).
        EntropyAssessmentReport report = AssertLivePasses(
            () => ShannonEntropyGauntlet.Evaluate(RandomNumberGenerator.GetBytes(131_072), "os-csprng-test"),
            static r => r.Verdict == EntropyVerdict.Pass,
            static r => $"{r.Verdict}: {string.Join("; ", r.FailureReasons)}");

        Assert.Equal(EntropyVerdict.Pass, report.Verdict);
        Assert.Empty(report.FailureReasons);
        Assert.True(report.ShannonEntropyBitsPerByte >= 7.99);
        Assert.True(report.MinEntropyBitsPerByte >= 7.5);
        Assert.InRange(report.OnesFraction, 0.495, 0.505);
        Assert.True(report.CompressionRatio >= 0.995);
        Assert.Equal(16, report.AutocorrelationLags.Count);
        Assert.True(report.MaxAbsAutocorrelation < 0.02);
        Assert.Equal(10_922, report.MarsagliaTripletsEvaluated);
        Assert.True(report.MarsagliaKsPValue >= ShannonEntropyGauntlet.SignificanceAlpha);
        Assert.True(report.Sp80090BHealth.Passed);
    }

    [Fact]
    public void Gauntlet_StuckZeroBuffer_FailsDecisively()
    {
        byte[] zeros = new byte[131_072];
        EntropyAssessmentReport report = ShannonEntropyGauntlet.Evaluate(zeros, "stuck-zero");

        Assert.Equal(EntropyVerdict.Fail, report.Verdict);
        Assert.Equal(0.0, report.ShannonEntropyBitsPerByte);
        Assert.Equal(0.0, report.MinEntropyBitsPerByte);
        Assert.Equal(0.0, report.OnesFraction);
        Assert.Equal(1.0, report.MaxAbsAutocorrelation);
        Assert.True(report.CompressionRatio < 0.05);
        Assert.Equal(1.0, report.MarsagliaModZeroFraction);
        Assert.Equal(0.0, report.MarsagliaKsPValue);
        Assert.False(report.Sp80090BHealth.RepetitionCountPassed);
        Assert.False(report.Sp80090BHealth.AdaptiveProportionPassed);
    }

    [Fact]
    public void Gauntlet_IbmRanduLcg_FailsMarsagliaHyperplaneTest()
    {
        byte[] randu = GenerateRanduBytes(131_072);
        EntropyAssessmentReport report = ShannonEntropyGauntlet.Evaluate(randu, "ctrl_randu_lcg");

        Assert.Equal(EntropyVerdict.Fail, report.Verdict);
        Assert.Equal(1.0, report.MarsagliaModZeroFraction);
        Assert.Equal(1.0, report.MarsagliaKsStat);
        Assert.Equal(0.0, report.MarsagliaKsPValue);
        Assert.True(report.MarsagliaEmptyBinFraction > 0.80);
        Assert.Contains(report.FailureReasons, static r => r.Contains("Marsaglia", StringComparison.Ordinal));
    }

    [Fact]
    public void Gauntlet_MildlyBiasedHighEntropySource_ClassifiesAsRawBiased()
    {
        // Map uniform bytes into 0..250: retains ~7.97 bits/byte and passes Marsaglia mod 2^31
        // uniformity while badly failing chi-square uniformity.
        byte[] raw = RandomNumberGenerator.GetBytes(131_072);
        for (int i = 0; i < raw.Length; i++)
        {
            raw[i] = (byte)(raw[i] % 251);
        }

        EntropyAssessmentReport report = ShannonEntropyGauntlet.Evaluate(raw, "modulo-251-biased");

        Assert.Equal(EntropyVerdict.RawBiased, report.Verdict);
        Assert.True(report.ShannonEntropyBitsPerByte > 7.9);
        Assert.True(report.ByteChiSquarePValue < ShannonEntropyGauntlet.SignificanceAlpha);
        Assert.True(report.Sp80090BHealth.RepetitionCountPassed);
    }

    [Fact]
    public void Gauntlet_LeftoverHashLemmaSizing_AndInputValidation()
    {
        Assert.Equal(48, ShannonEntropyGauntlet.ComputeLeftoverHashInputBytes(256.0, 8.0, 64.0));
        Assert.Equal(96, ShannonEntropyGauntlet.ComputeLeftoverHashInputBytes(256.0, 4.0, 64.0));

        Assert.Throws<ArgumentException>(() => ShannonEntropyGauntlet.Evaluate(new byte[255], "too-small"));
        Assert.Throws<ArgumentOutOfRangeException>(() => ShannonEntropyGauntlet.ComputeLeftoverHashInputBytes(0.0, 8.0));
        Assert.Throws<ArgumentOutOfRangeException>(() => ShannonEntropyGauntlet.ComputeLeftoverHashInputBytes(256.0, 0.0));
    }

    [Fact]
    public void HybridSeeder_PassesGauntlet_AndSupportsThreadRaceMode()
    {
        (HybridEntropyAttestation attestation, EntropyAssessmentReport report) = AssertLivePasses(
            () =>
            {
                byte[] hybrid = HybridEntropySeeder.CreateSeed(131_072, out HybridEntropyAttestation att);
                return (att, ShannonEntropyGauntlet.Evaluate(hybrid, "hybrid-csprng-qpc"));
            },
            static pair => pair.Item2.Verdict == EntropyVerdict.Pass,
            static pair => $"{pair.Item2.Verdict}: {string.Join("; ", pair.Item2.FailureReasons)}");

        Assert.Equal(EntropyVerdict.Pass, report.Verdict);
        Assert.Equal(131_072, attestation.RequestedBytes);
        Assert.Equal(HybridEntropySeeder.OsSeedBytes, attestation.OsCsprngSeedBytes);
        Assert.Equal(256, attestation.RawJitterBytesHarvested);
        Assert.Equal(8, attestation.ConditioningRatio);
        Assert.False(attestation.UsedThreadRaceJitter);

        (HybridEntropyAttestation raceAttestation, EntropyAssessmentReport raceReport) = AssertLivePasses(
            () =>
            {
                byte[] raceBuf = new byte[65_536];
                HybridEntropyAttestation raceAtt = HybridEntropySeeder.Fill(raceBuf, includeThreadRaceJitter: true);
                return (raceAtt, ShannonEntropyGauntlet.Evaluate(raceBuf, "hybrid-race"));
            },
            static pair => pair.Item2.Verdict == EntropyVerdict.Pass,
            static pair => $"{pair.Item2.Verdict}: {string.Join("; ", pair.Item2.FailureReasons)}");
        Assert.True(raceAttestation.UsedThreadRaceJitter);
        Assert.Equal(EntropyVerdict.Pass, raceReport.Verdict);

        // Verify empty destination no-op and ratio guard.
        HybridEntropyAttestation emptyAtt = HybridEntropySeeder.Fill(Span<byte>.Empty);
        Assert.Equal(0, emptyAtt.RequestedBytes);
        Assert.Throws<ArgumentOutOfRangeException>(() => HybridEntropySeeder.Fill(new byte[32], conditioningRatio: 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => HybridEntropySeeder.Fill(new byte[32], conditioningRatio: HybridEntropySeeder.MaxConditioningRatio + 1));

        // Ensure AOT JSON source-gen serializes attestation cleanly.
        string json = JsonSerializer.Serialize(attestation, ShieldJsonContext.Default.HybridEntropyAttestation);
        Assert.Contains("\"RequestedBytes\": 131072", json, StringComparison.Ordinal);
    }

    [Fact]
    public void HybridSeeder_Mix_NeverDegradesOsCsprngAndIncorporatesJitter()
    {
        byte[] osSeedA = RandomNumberGenerator.GetBytes(32);
        byte[] osSeedB = RandomNumberGenerator.GetBytes(32);
        byte[] zeroJitter = new byte[256];
        byte[] jitterB = new byte[256];
        jitterB[17] = 0x5A;

        // Same OS seed, different jitter -> different output (jitter contributes).
        byte[] out1 = new byte[64];
        byte[] out2 = new byte[64];
        HybridEntropySeeder.Mix(osSeedA, zeroJitter, out1);
        HybridEntropySeeder.Mix(osSeedA, jitterB, out2);
        Assert.NotEqual(out1, out2);

        // Adversarial constant all-zero jitter, different OS seeds -> different output.
        byte[] out3 = new byte[64];
        HybridEntropySeeder.Mix(osSeedB, zeroJitter, out3);
        Assert.NotEqual(out1, out3);

        // Even with constant all-zero jitter, 131 KiB output passes the full gauntlet.
        // Use a deterministic test seed so CI never flakes on a 0.1% statistical tail across OS matrix runs.
        byte[] deterministicSeed = SHA256.HashData("glacier-shield-adversarial-zero-jitter-test-v1"u8);
        byte[] largeOut = new byte[131_072];
        HybridEntropySeeder.Mix(deterministicSeed, zeroJitter, largeOut);
        EntropyAssessmentReport mixReport = ShannonEntropyGauntlet.Evaluate(largeOut, "adversarial-zero-jitter");
        Assert.True(
            mixReport.Verdict == EntropyVerdict.Pass,
            $"Expected Pass under constant zero jitter, got {mixReport.Verdict}: {string.Join("; ", mixReport.FailureReasons)}");
    }

    [Fact]
    public async Task Cli_EntropyCommand_CoversOsHybridFileAndSafetyGuards()
    {
        string tempDir = Directory.CreateTempSubdirectory("glacier_shield_entropy_").FullName;
        try
        {
            // 1. OS CSPRNG text output (2-draw guard for alpha=0.001 tail across CI runs)
            string osText = AssertLivePasses(
                () =>
                {
                    using var stdout = new StringWriter();
                    using var stderr = new StringWriter();
                    int code = ShieldCliApp.RunAsync(["entropy", "--sample-os-csprng", "--bytes", "65536", "--format", "text"], stdout, stderr).GetAwaiter().GetResult();
                    Assert.Equal(0, code);
                    return stdout.ToString();
                },
                static t => t.Contains("Verdict:             PASS", StringComparison.Ordinal),
                static t => t);
            Assert.Contains(ShieldDeclarations.CodeChangeDateUtc, osText, StringComparison.Ordinal);
            Assert.Contains("READ-ONLY", osText, StringComparison.OrdinalIgnoreCase);

            // 2. Hybrid JSON output via source-gen ShieldJsonContext
            string hybridJson = AssertLivePasses(
                () =>
                {
                    using var stdout = new StringWriter();
                    using var stderr = new StringWriter();
                    int code = ShieldCliApp.RunAsync(["entropy", "--sample-hybrid", "--bytes", "65536", "--format", "json"], stdout, stderr).GetAwaiter().GetResult();
                    Assert.Equal(0, code);
                    return stdout.ToString();
                },
                static j =>
                {
                    using var doc = JsonDocument.Parse(j);
                    return doc.RootElement.GetProperty("report").GetProperty("Verdict").GetString() == "Pass";
                },
                static j => j);
            using (var doc = JsonDocument.Parse(hybridJson))
            {
                Assert.Equal("glacier-shield-report/1.0", doc.RootElement.GetProperty("schema").GetString());
                Assert.Equal("entropy", doc.RootElement.GetProperty("reportType").GetString());
                Assert.True(doc.RootElement.GetProperty("declarations").GetProperty("readOnly").GetBoolean());
                Assert.Equal("Pass", doc.RootElement.GetProperty("report").GetProperty("Verdict").GetString());
            }

            // 3. Failing --file with --fail-on-entropy-fail returns exit code 1
            string zeroPath = Path.Combine(tempDir, "zeros.bin");
            await File.WriteAllBytesAsync(zeroPath, new byte[4096]);
            using (var stdout = new StringWriter())
            using (var stderr = new StringWriter())
            {
                int code = await ShieldCliApp.RunAsync(
                    ["entropy", "--file", zeroPath, "--fail-on-entropy-fail"],
                    stdout,
                    stderr);
                Assert.Equal(1, code);
                Assert.Contains("FAIL", stdout.ToString(), StringComparison.Ordinal);
            }

            // 4. SafeReportWriter blocks overwriting the audited input file
            using (var stdout = new StringWriter())
            using (var stderr = new StringWriter())
            {
                int code = await ShieldCliApp.RunAsync(
                    ["entropy", "--file", zeroPath, "--out", zeroPath, "--overwrite-report"],
                    stdout,
                    stderr);
                Assert.Equal(2, code);
                Assert.Contains(ShieldDeclarations.CodeChangeDateUtc, stderr.ToString(), StringComparison.Ordinal);
            }

            // 5. Markdown report written cleanly to safe output path
            string goodPath = Path.Combine(tempDir, "good.bin");
            string mdOut = Path.Combine(tempDir, "report.md");
            await File.WriteAllBytesAsync(goodPath, RandomNumberGenerator.GetBytes(131_072));
            using (var stdout = new StringWriter())
            using (var stderr = new StringWriter())
            {
                int code = await ShieldCliApp.RunAsync(
                    ["entropy", "--file", goodPath, "--format", "markdown", "--out", mdOut],
                    stdout,
                    stderr);
                Assert.Equal(0, code);
                Assert.True(File.Exists(mdOut));
                string md = await File.ReadAllTextAsync(mdOut);
                Assert.Contains("Glacier.Shield Entropy Health Gauntlet", md, StringComparison.Ordinal);
                Assert.Contains(ShieldDeclarations.CodeChangeDateUtc, md, StringComparison.Ordinal);
            }

            // 6. Invalid argument combinations return exit code 2
            using (var stdout = new StringWriter())
            using (var stderr = new StringWriter())
            {
                Assert.Equal(2, await ShieldCliApp.RunAsync(["entropy"], stdout, stderr));
                Assert.Equal(2, await ShieldCliApp.RunAsync(["entropy", "--sample-os-csprng", "--sample-hybrid"], stdout, stderr));
                Assert.Equal(2, await ShieldCliApp.RunAsync(["entropy", "--sample-os-csprng", "--bytes", "128"], stdout, stderr));
                Assert.Equal(2, await ShieldCliApp.RunAsync(["entropy", "--sample-os-csprng", "--assumed-min-entropy", "9"], stdout, stderr));
                Assert.Equal(2, await ShieldCliApp.RunAsync(["entropy", "--sample-os-csprng", "--format", "sarif"], stdout, stderr));
            }
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void StartupSelfTest_PassesHealthyHost_AndDetectsNegativeControls()
    {
        // Fast default boot-time self-test (1 KiB SP 800-90B + block distinctness)
        EntropyStartupSelfTestResult fast = EntropyStartupSelfTest.Run();
        Assert.True(fast.Passed);
        Assert.True(fast.OsHealthPassed);
        Assert.True(fast.OsDistinctBlocks);
        Assert.True(fast.HybridHealthPassed);
        Assert.True(fast.HybridDistinctFromOs);
        Assert.Null(fast.GauntletReport);
        Assert.Empty(fast.FailureReasons);

        // Fail-closed helper succeeds cleanly on healthy host (2-draw guard for full-gauntlet alpha=0.001 tail)
        EntropyStartupSelfTestResult asserted = AssertLivePasses(
            () => EntropyStartupSelfTest.Run(sampleBytes: 65_536, runFullGauntlet: true),
            static r => r.Passed,
            static r => string.Join("; ", r.FailureReasons));
        Assert.True(asserted.Passed);
        Assert.NotNull(asserted.GauntletReport);
        Assert.Equal(EntropyVerdict.Pass, asserted.GauntletReport!.Verdict);

        // Also exercise AssertHealthy API directly (fast SP 800-90B + block-distinctness mode)
        Assert.True(EntropyStartupSelfTest.AssertHealthy().Passed);

        // Negative control 1: stuck-zero OS stream
        byte[] zeros = new byte[1024];
        byte[] good = RandomNumberGenerator.GetBytes(1024);
        EntropyStartupSelfTestResult stuckOs = EntropyStartupSelfTest.EvaluateStreams(zeros, good);
        Assert.False(stuckOs.Passed);
        Assert.False(stuckOs.OsHealthPassed);
        Assert.False(stuckOs.OsDistinctBlocks);
        Assert.Contains(stuckOs.FailureReasons, static r => r.Contains("OS SP800-90B", StringComparison.Ordinal));

        // Negative control 2: identical OS & hybrid streams
        EntropyStartupSelfTestResult identical = EntropyStartupSelfTest.EvaluateStreams(good, good);
        Assert.False(identical.Passed);
        Assert.False(identical.HybridDistinctFromOs);

        // Negative control 3: IBM RANDU hybrid stream with full gauntlet
        byte[] osLarge = RandomNumberGenerator.GetBytes(16_384);
        byte[] randuLarge = GenerateRanduBytes(16_384);
        EntropyStartupSelfTestResult randuRes = EntropyStartupSelfTest.EvaluateStreams(osLarge, randuLarge, runFullGauntlet: true);
        Assert.False(randuRes.Passed);
        Assert.NotNull(randuRes.GauntletReport);
        Assert.Equal(EntropyVerdict.Fail, randuRes.GauntletReport!.Verdict);

        // Input guards & AOT JSON serialization
        Assert.Throws<ArgumentOutOfRangeException>(() => EntropyStartupSelfTest.Run(sampleBytes: 128));
        Assert.Throws<ArgumentOutOfRangeException>(() => EntropyStartupSelfTest.Run(assumedMinEntropyBitsPerByte: 9.0));
        string json = JsonSerializer.Serialize(asserted, ShieldJsonContext.Default.EntropyStartupSelfTestResult);
        Assert.Contains("\"Passed\": true", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cli_EntropySelfTest_CoversTextJsonAndValidationGuards()
    {
        using (var stdout = new StringWriter())
        using (var stderr = new StringWriter())
        {
            int code = await ShieldCliApp.RunAsync(["entropy", "--self-test", "--format", "text"], stdout, stderr);
            Assert.Equal(0, code);
            string text = stdout.ToString();
            Assert.Contains("Status:              PASS", text, StringComparison.Ordinal);
            Assert.Contains(ShieldDeclarations.CodeChangeDateUtc, text, StringComparison.Ordinal);
            Assert.Contains("READ-ONLY", text, StringComparison.OrdinalIgnoreCase);
        }

        string selfTestJson = AssertLivePasses(
            () =>
            {
                using var stdout = new StringWriter();
                using var stderr = new StringWriter();
                int code = ShieldCliApp.RunAsync(
                    ["entropy", "--self-test", "--full-gauntlet", "--bytes", "65536", "--format", "json"],
                    stdout,
                    stderr).GetAwaiter().GetResult();
                return (code, stdout.ToString());
            },
            static r => r.code == 0,
            static r => $"exit={r.code} out={r.Item2}").Item2;
        using (var doc = JsonDocument.Parse(selfTestJson))
        {
            Assert.Equal("glacier-shield-report/1.0", doc.RootElement.GetProperty("schema").GetString());
            Assert.Equal("entropy-self-test", doc.RootElement.GetProperty("reportType").GetString());
            Assert.True(doc.RootElement.GetProperty("report").GetProperty("Passed").GetBoolean());
            Assert.Equal("Pass", doc.RootElement.GetProperty("report").GetProperty("GauntletReport").GetProperty("Verdict").GetString());
        }

        using (var stdout = new StringWriter())
        using (var stderr = new StringWriter())
        {
            Assert.Equal(2, await ShieldCliApp.RunAsync(["entropy", "--self-test", "--sample-os-csprng"], stdout, stderr));
            Assert.Equal(2, await ShieldCliApp.RunAsync(["entropy", "--self-test", "--bytes", "128"], stdout, stderr));
            Assert.Equal(2, await ShieldCliApp.RunAsync(["entropy", "--self-test", "--format", "markdown"], stdout, stderr));
        }
    }
}
