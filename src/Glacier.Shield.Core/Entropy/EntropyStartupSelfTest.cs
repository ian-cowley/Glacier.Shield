namespace Glacier.Shield.Core.Entropy;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;

/// <summary>
/// Non-secret summary produced by <see cref="EntropyStartupSelfTest"/>.
/// Contains health flags and statistical metrics only — zero raw seed bytes.
/// </summary>
public sealed record EntropyStartupSelfTestResult(
    bool Passed,
    DateTimeOffset CheckedAtUtc,
    double ElapsedMs,
    int SampleBytes,
    bool OsHealthPassed,
    bool OsDistinctBlocks,
    int OsMaxRunLength,
    bool HybridHealthPassed,
    bool HybridDistinctFromOs,
    int HybridMaxRunLength,
    int RepetitionCutoff,
    int AdaptiveCutoff,
    EntropyAssessmentReport? GauntletReport,
    IReadOnlyList<string> FailureReasons);

/// <summary>
/// Fast, opt-in boot-time RNG self-test combining NIST SP 800-90B continuous health
/// checks (RCT + APT) on both the OS CSPRNG and <see cref="HybridEntropySeeder"/>,
/// duplicate-block sanity checks, and an optional full <see cref="ShannonEntropyGauntlet"/> run.
/// </summary>
public static class EntropyStartupSelfTest
{
    public const int DefaultSampleBytes = 1024;
    public const int MinSampleBytes = 256;
    public const int MaxSampleBytes = 65_536;
    private const int DistinctBlockSize = 32;

    /// <summary>
    /// Runs the startup entropy health self-test and returns a non-secret result record.
    /// All temporary sample buffers are zeroed via <see cref="CryptographicOperations.ZeroMemory"/>.
    /// </summary>
    public static EntropyStartupSelfTestResult Run(
        int sampleBytes = DefaultSampleBytes,
        bool includeThreadRaceJitter = false,
        double assumedMinEntropyBitsPerByte = 6.0,
        bool runFullGauntlet = false)
    {
        if (sampleBytes < MinSampleBytes || sampleBytes > MaxSampleBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(sampleBytes),
                $"Startup self-test sample size must be between {MinSampleBytes} and {MaxSampleBytes} bytes (got {sampleBytes}).");
        }

        if (assumedMinEntropyBitsPerByte <= 0.0 || assumedMinEntropyBitsPerByte > 8.0 || double.IsNaN(assumedMinEntropyBitsPerByte))
        {
            throw new ArgumentOutOfRangeException(
                nameof(assumedMinEntropyBitsPerByte),
                "Assumed min-entropy must lie in (0, 8].");
        }

        var sw = Stopwatch.StartNew();
        byte[] osSample = new byte[sampleBytes];
        byte[] hybridSample = new byte[sampleBytes];

        try
        {
            RandomNumberGenerator.Fill(osSample);
            HybridEntropySeeder.Fill(hybridSample, includeThreadRaceJitter);
            sw.Stop();

            return EvaluateStreams(
                osSample,
                hybridSample,
                assumedMinEntropyBitsPerByte,
                runFullGauntlet,
                sw.Elapsed.TotalMilliseconds);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(osSample);
            CryptographicOperations.ZeroMemory(hybridSample);
        }
    }

    /// <summary>
    /// Fail-closed one-line boot guard for production services. Throws
    /// <see cref="CryptographicException"/> if the host RNG self-test fails.
    /// </summary>
    public static EntropyStartupSelfTestResult AssertHealthy(
        int sampleBytes = DefaultSampleBytes,
        bool includeThreadRaceJitter = false,
        double assumedMinEntropyBitsPerByte = 6.0,
        bool runFullGauntlet = false)
    {
        EntropyStartupSelfTestResult result = Run(
            sampleBytes,
            includeThreadRaceJitter,
            assumedMinEntropyBitsPerByte,
            runFullGauntlet);

        if (!result.Passed)
        {
            throw new CryptographicException(
                $"Entropy startup self-test failed: {string.Join("; ", result.FailureReasons)}");
        }

        return result;
    }

    /// <summary>
    /// Internal evaluator accepting caller-supplied sample spans so unit tests can inject
    /// deterministic negative controls (stuck bytes, identical streams, broken LCGs).
    /// </summary>
    internal static EntropyStartupSelfTestResult EvaluateStreams(
        ReadOnlySpan<byte> osSample,
        ReadOnlySpan<byte> hybridSample,
        double assumedMinEntropyBitsPerByte = 6.0,
        bool runFullGauntlet = false,
        double elapsedMs = 0.0)
    {
        if (osSample.Length < MinSampleBytes || hybridSample.Length != osSample.Length)
        {
            throw new ArgumentException("OS and hybrid samples must have equal length >= 256 bytes.");
        }

        Sp80090BHealthResult osHealth = Sp80090BHealthMonitor.EvaluateBytes(osSample, assumedMinEntropyBitsPerByte);
        Sp80090BHealthResult hybridHealth = Sp80090BHealthMonitor.EvaluateBytes(hybridSample, assumedMinEntropyBitsPerByte);

        // Verify consecutive 32-byte blocks are not stuck/repeated (basic FIPS 140-3 CRNGT analog).
        bool osDistinctBlocks = AreConsecutiveBlocksDistinct(osSample);
        bool hybridDistinctFromOs = !osSample.SequenceEqual(hybridSample);

        EntropyAssessmentReport? gauntlet = runFullGauntlet
            ? ShannonEntropyGauntlet.Evaluate(hybridSample, "startup-hybrid-self-test", assumedMinEntropyBitsPerByte)
            : null;

        var failures = new List<string>();
        if (!osHealth.RepetitionCountPassed)
        {
            failures.Add($"OS SP800-90B RCT failed (maxRun={osHealth.MaxRunLength} >= {osHealth.RepetitionCutoff})");
        }
        if (!osHealth.AdaptiveProportionPassed)
        {
            failures.Add($"OS SP800-90B APT failed (maxWindow={osHealth.MaxWindowCount} >= {osHealth.AdaptiveCutoff})");
        }
        if (!osDistinctBlocks)
        {
            failures.Add("OS CSPRNG emitted duplicate consecutive 32-byte blocks");
        }
        if (!hybridHealth.RepetitionCountPassed)
        {
            failures.Add($"Hybrid SP800-90B RCT failed (maxRun={hybridHealth.MaxRunLength} >= {hybridHealth.RepetitionCutoff})");
        }
        if (!hybridHealth.AdaptiveProportionPassed)
        {
            failures.Add($"Hybrid SP800-90B APT failed (maxWindow={hybridHealth.MaxWindowCount} >= {hybridHealth.AdaptiveCutoff})");
        }
        if (!hybridDistinctFromOs)
        {
            failures.Add("Hybrid stream matched OS CSPRNG stream verbatim");
        }
        if (gauntlet != null && gauntlet.Verdict != EntropyVerdict.Pass)
        {
            failures.Add($"Full gauntlet verdict={gauntlet.Verdict} ({string.Join(", ", gauntlet.FailureReasons)})");
        }

        return new EntropyStartupSelfTestResult(
            Passed: failures.Count == 0,
            CheckedAtUtc: DateTimeOffset.UtcNow,
            ElapsedMs: elapsedMs,
            SampleBytes: osSample.Length,
            OsHealthPassed: osHealth.Passed,
            OsDistinctBlocks: osDistinctBlocks,
            OsMaxRunLength: osHealth.MaxRunLength,
            HybridHealthPassed: hybridHealth.Passed,
            HybridDistinctFromOs: hybridDistinctFromOs,
            HybridMaxRunLength: hybridHealth.MaxRunLength,
            RepetitionCutoff: osHealth.RepetitionCutoff,
            AdaptiveCutoff: osHealth.AdaptiveCutoff,
            GauntletReport: gauntlet,
            FailureReasons: failures);
    }

    private static bool AreConsecutiveBlocksDistinct(ReadOnlySpan<byte> sample)
    {
        for (int offset = DistinctBlockSize; offset + DistinctBlockSize <= sample.Length; offset += DistinctBlockSize)
        {
            if (sample.Slice(offset - DistinctBlockSize, DistinctBlockSize)
                .SequenceEqual(sample.Slice(offset, DistinctBlockSize)))
            {
                return false;
            }
        }

        return true;
    }
}
