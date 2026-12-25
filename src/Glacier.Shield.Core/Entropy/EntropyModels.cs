namespace Glacier.Shield.Core.Entropy;

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

/// <summary>
/// Overall classification returned by <see cref="ShannonEntropyGauntlet"/>.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<EntropyVerdict>))]
public enum EntropyVerdict
{
    Pass = 0,
    RawBiased = 1,
    Fail = 2
}

/// <summary>
/// Results of NIST SP 800-90B Section 4.4 continuous Repetition Count (RCT) and
/// Adaptive Proportion (APT) health tests over a sample stream.
/// </summary>
public sealed record Sp80090BHealthResult(
    bool RepetitionCountPassed,
    int MaxRunLength,
    int RepetitionCutoff,
    bool AdaptiveProportionPassed,
    int MaxWindowCount,
    int AdaptiveCutoff,
    int WindowSize,
    double Alpha,
    double AssumedMinEntropyPerSample,
    int SamplesEvaluated)
{
    public bool Passed => RepetitionCountPassed && AdaptiveProportionPassed;
}

/// <summary>
/// Complete diagnostic report from the 8-test <see cref="ShannonEntropyGauntlet"/>
/// plus NIST SP 800-90B continuous health tests. Contains statistical metrics only
/// and never stores raw sample bytes.
/// </summary>
public sealed record EntropyAssessmentReport(
    string SourceLabel,
    DateTimeOffset EvaluatedAtUtc,
    int SampleBytes,
    int SampleBits,
    double ShannonEntropyBitsPerByte,
    double MinEntropyBitsPerByte,
    double OnesFraction,
    double MonobitPValue,
    double ByteChiSquareStat,
    double ByteChiSquarePValue,
    double RunsPValue,
    IReadOnlyList<double> AutocorrelationLags,
    double MaxAbsAutocorrelation,
    double CompressionRatio,
    int MarsagliaTripletsEvaluated,
    double MarsagliaModZeroFraction,
    double MarsagliaKsStat,
    double MarsagliaKsPValue,
    double MarsagliaEmptyBinFraction,
    Sp80090BHealthResult Sp80090BHealth,
    EntropyVerdict Verdict,
    IReadOnlyList<string> FailureReasons)
{
    /// <summary>
    /// Computes the minimum raw sample bytes required to extract <paramref name="targetEntropyBits"/>
    /// with statistical distance <c>2^-securityMarginBits</c> under the Leftover Hash Lemma,
    /// using this report's measured worst-case min-entropy per byte.
    /// </summary>
    public int RequiredRawBytesForSecurityTarget(double targetEntropyBits, double securityMarginBits = 64.0) =>
        ShannonEntropyGauntlet.ComputeLeftoverHashInputBytes(targetEntropyBits, MinEntropyBitsPerByte, securityMarginBits);
}

/// <summary>
/// Non-secret metadata describing a <see cref="HybridEntropySeeder"/> draw.
/// Contains zero raw seed or jitter bytes.
/// </summary>
public sealed record HybridEntropyAttestation(
    DateTimeOffset GeneratedAtUtc,
    int RequestedBytes,
    int OsCsprngSeedBytes,
    int RawJitterBytesHarvested,
    int ConditioningRatio,
    bool UsedThreadRaceJitter,
    double ElapsedMs,
    bool JitterHealthPassed,
    int MaxJitterRunLength,
    int JitterRepetitionCutoff);
