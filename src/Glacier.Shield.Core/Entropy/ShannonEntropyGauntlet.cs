namespace Glacier.Shield.Core.Entropy;

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Numerics;
using Glacier.Shield.Core.Compliance;

/// <summary>
/// Pure C# Native AOT 8-test cryptographic &amp; physical entropy gauntlet (ported from
/// Glacier.ScienceLab PROJECT SHANNON) combined with NIST SP 800-90B Section 4.4
/// continuous health tests (RCT and APT).
/// </summary>
public static class ShannonEntropyGauntlet
{
    public const int MinimumSampleBytes = 256;
    public const int DefaultAutocorrelationMaxLag = 16;
    public const int MarsagliaMaxTriplets = 15_000;
    public const int MarsagliaHistogramBins = 180;
    public const double SignificanceAlpha = 0.001;

    /// <summary>
    /// Computes the minimum raw input bytes needed by a universal hash / SHA-256 conditioner
    /// under the Leftover Hash Lemma: <c>m_raw_bits &gt;= targetEntropyBits + 2 * securityMarginBits</c>,
    /// converted to bytes using <paramref name="minEntropyBitsPerInputByte"/>.
    /// </summary>
    public static int ComputeLeftoverHashInputBytes(
        double targetEntropyBits,
        double minEntropyBitsPerInputByte,
        double securityMarginBits = 64.0)
    {
        if (targetEntropyBits <= 0.0 || double.IsNaN(targetEntropyBits) || double.IsInfinity(targetEntropyBits))
        {
            throw new ArgumentOutOfRangeException(nameof(targetEntropyBits), "Target entropy bits must be finite and positive.");
        }

        if (securityMarginBits < 0.0 || double.IsNaN(securityMarginBits) || double.IsInfinity(securityMarginBits))
        {
            throw new ArgumentOutOfRangeException(nameof(securityMarginBits), "Security margin bits must be finite and non-negative.");
        }

        if (minEntropyBitsPerInputByte <= 0.0 || double.IsNaN(minEntropyBitsPerInputByte))
        {
            throw new ArgumentOutOfRangeException(nameof(minEntropyBitsPerInputByte), "Min-entropy per byte must be strictly positive.");
        }

        double requiredBits = targetEntropyBits + 2.0 * securityMarginBits;
        double requiredBytes = Math.Ceiling(requiredBits / minEntropyBitsPerInputByte);
        return requiredBytes >= int.MaxValue ? int.MaxValue : (int)requiredBytes;
    }

    /// <summary>
    /// Evaluates a raw byte sample against the full 8-test Shannon/NIST/Marsaglia entropy
    /// gauntlet and NIST SP 800-90B continuous health tests.
    /// </summary>
    public static EntropyAssessmentReport Evaluate(
        ReadOnlySpan<byte> data,
        string sourceLabel = "sample",
        double assumedMinEntropyBitsPerByte = 6.0,
        double healthAlpha = Sp80090BHealthMonitor.DefaultAlpha)
    {
        if (data.Length < MinimumSampleBytes)
        {
            throw new ArgumentException(
                $"Entropy evaluation requires at least {MinimumSampleBytes} bytes (received {data.Length}).",
                nameof(data));
        }

        string safeLabel = ShieldDeclarations.SanitizeUntrustedSingleLine(sourceLabel, 160);
        if (string.IsNullOrEmpty(safeLabel))
        {
            safeLabel = "sample";
        }

        int nBytes = data.Length;
        long nBitsLong = (long)nBytes * 8L;
        int nBits = checked((int)nBitsLong);

        // 1. Byte frequency counts -> H1 (Shannon) and H_inf (plug-in min-entropy)
        Span<int> counts = stackalloc int[256];
        counts.Clear();
        long totalOnes = 0;
        long byteSum = 0;
        foreach (byte b in data)
        {
            counts[b]++;
            totalOnes += BitOperations.PopCount(b);
            byteSum += b;
        }

        double h1 = 0.0;
        int maxCount = 0;
        double invN = 1.0 / nBytes;
        for (int i = 0; i < 256; i++)
        {
            int c = counts[i];
            if (c > maxCount)
            {
                maxCount = c;
            }

            if (c > 0)
            {
                double p = c * invN;
                h1 -= p * Math.Log2(p);
            }
        }

        // Avoid displaying -0.0 for completely stuck constant streams.
        if (h1 <= 0.0)
        {
            h1 = 0.0;
        }

        double hInf = maxCount > 0 ? -Math.Log2(maxCount * invN) : 0.0;
        if (hInf <= 0.0)
        {
            hInf = 0.0;
        }

        // 2. NIST SP 800-22 Section 2.1 Monobit Frequency Test
        double onesFraction = totalOnes / (double)nBits;
        double sObs = Math.Abs(2.0 * totalOnes - nBits) / Math.Sqrt(nBits);
        double monobitP = ShannonMath.Erfc(sObs / Math.Sqrt(2.0));

        // 3. Byte Chi-Square Goodness-of-Fit (df = 255)
        double expected = nBytes / 256.0;
        double chi2Stat = 0.0;
        for (int i = 0; i < 256; i++)
        {
            double diff = counts[i] - expected;
            chi2Stat += (diff * diff) / expected;
        }

        double chi2P = ShannonMath.ChiSquareSurvival(chi2Stat, 255.0);

        // 4. NIST SP 800-22 Section 2.3 Runs Test (MSB-first bit order)
        double runsP = ComputeRunsPValue(data, nBits, onesFraction);

        // 5. Lag 1..16 byte autocorrelation spectrum
        double[] lags = ComputeAutocorrelation(data, byteSum / (double)nBytes, DefaultAutocorrelationMaxLag);
        double maxAbsAc = 0.0;
        for (int i = 0; i < lags.Length; i++)
        {
            double absR = Math.Abs(lags[i]);
            if (absR > maxAbsAc)
            {
                maxAbsAc = absR;
            }
        }

        // 6. ZLib compressibility ratio (zero-buffer CountingStream)
        double compressionRatio = ComputeZLibCompressionRatio(data);

        // 7. 3D Marsaglia (9, -6, 1) hyperplane spectral test
        (int triplets, double modZeroFrac, double ksStat, double ksP, double emptyBinFrac) = ComputeMarsagliaSpectralTest(data);

        // 8. NIST SP 800-90B Section 4.4 continuous health tests (RCT + APT)
        Sp80090BHealthResult health = Sp80090BHealthMonitor.EvaluateBytes(
            data,
            assumedMinEntropyBitsPerByte,
            healthAlpha);

        // Classification thresholds matching PROJECT SHANNON, with Bonferroni + Cornish-Fisher
        // correction for H_inf (FWER <= 0.001 across 256 bins), Miller-Madow finite-sample floor
        // for H1 below 64 KiB, and 5-sigma scale-aware autocorrelation bound across 16 lags.
        double hInfMin = ComputeMinEntropyFloor(nBytes);
        double h1Min = ComputeShannonFloor(nBytes);
        double acLimit = Math.Max(0.02, 5.0 / Math.Sqrt(nBytes));

        var failures = new List<string>();
        if (h1 < h1Min) failures.Add($"H1={h1:F4} < {h1Min:F4} bits/byte");
        if (hInf < hInfMin) failures.Add($"H_inf={hInf:F4} < {hInfMin:F4} bits/byte");
        if (monobitP < SignificanceAlpha) failures.Add($"Monobit p={monobitP:E2} < {SignificanceAlpha:E1}");
        if (chi2P < SignificanceAlpha) failures.Add($"Chi2 p={chi2P:E2} < {SignificanceAlpha:E1}");
        if (runsP < SignificanceAlpha) failures.Add($"Runs p={runsP:E2} < {SignificanceAlpha:E1}");
        if (maxAbsAc >= acLimit) failures.Add($"Max|autocorr|={maxAbsAc:F4} >= {acLimit:F4}");
        if (compressionRatio < 0.995) failures.Add($"ZLib ratio={compressionRatio:F4} < 0.9950");
        if (ksP < SignificanceAlpha) failures.Add($"Marsaglia (9,-6,1) KS p={ksP:E2} < {SignificanceAlpha:E1}");
        if (!health.RepetitionCountPassed) failures.Add($"SP800-90B RCT maxRun={health.MaxRunLength} >= {health.RepetitionCutoff}");
        if (!health.AdaptiveProportionPassed) failures.Add($"SP800-90B APT maxWindow={health.MaxWindowCount} >= {health.AdaptiveCutoff}");

        EntropyVerdict verdict;
        if (failures.Count == 0)
        {
            verdict = EntropyVerdict.Pass;
        }
        else if (h1 >= 6.0 && ksP >= SignificanceAlpha && health.RepetitionCountPassed)
        {
            verdict = EntropyVerdict.RawBiased;
        }
        else
        {
            verdict = EntropyVerdict.Fail;
        }

        return new EntropyAssessmentReport(
            SourceLabel: safeLabel,
            EvaluatedAtUtc: DateTimeOffset.UtcNow,
            SampleBytes: nBytes,
            SampleBits: nBits,
            ShannonEntropyBitsPerByte: h1,
            MinEntropyBitsPerByte: hInf,
            OnesFraction: onesFraction,
            MonobitPValue: monobitP,
            ByteChiSquareStat: chi2Stat,
            ByteChiSquarePValue: chi2P,
            RunsPValue: runsP,
            AutocorrelationLags: lags,
            MaxAbsAutocorrelation: maxAbsAc,
            CompressionRatio: compressionRatio,
            MarsagliaTripletsEvaluated: triplets,
            MarsagliaModZeroFraction: modZeroFrac,
            MarsagliaKsStat: ksStat,
            MarsagliaKsPValue: ksP,
            MarsagliaEmptyBinFraction: emptyBinFrac,
            Sp80090BHealth: health,
            Verdict: verdict,
            FailureReasons: failures);
    }

    private static double ComputeMinEntropyFloor(int nBytes)
    {
        // Family-wise error rate <= 0.001 across 256 byte bins: Phi^-1(1 - 0.001 / 256) ≈ 4.616.
        // Cornish-Fisher skewness term ((z^2 - 1) / 3) corrects the right-skewed Binomial/Poisson
        // upper tail at smaller sample sizes (e.g., 16-32 KiB) without weakening bias detection.
        const double z = 4.616;
        double mu = nBytes / 256.0;
        double variance = mu * (1.0 - (1.0 / 256.0));
        double upperCount = mu + z * Math.Sqrt(variance) + (z * z - 1.0) / 3.0;
        return Math.Max(0.0, Math.Min(8.0, -Math.Log2(upperCount / nBytes)));
    }

    private static double ComputeShannonFloor(int nBytes)
    {
        if (nBytes >= 100_000)
        {
            return 7.99;
        }

        if (nBytes >= 65_536)
        {
            return 7.985;
        }

        // Miller-Madow finite-sample bias: E[H1_hat] ≈ 8 - (K - 1) / (2 * N * ln 2)
        double bias = 255.0 / (2.0 * nBytes * Math.Log(2.0));
        return Math.Max(0.0, Math.Min(7.985, 8.0 - 2.5 * bias - 0.005));
    }

    private static double ComputeRunsPValue(ReadOnlySpan<byte> data, int nBits, double pi)
    {
        double tau = 2.0 / Math.Sqrt(nBits);
        if (Math.Abs(pi - 0.5) >= tau)
        {
            return 0.0;
        }

        long vObs = 1;
        int prevBit = (data[0] >> 7) & 1;
        for (int i = 0; i < data.Length; i++)
        {
            byte b = data[i];
            int startShift = i == 0 ? 6 : 7;
            for (int shift = startShift; shift >= 0; shift--)
            {
                int bit = (b >> shift) & 1;
                if (bit != prevBit)
                {
                    vObs++;
                    prevBit = bit;
                }
            }
        }

        double denom = 2.0 * Math.Sqrt(2.0 * nBits) * pi * (1.0 - pi);
        if (denom <= 0.0)
        {
            return 0.0;
        }

        double expectedRuns = 2.0 * nBits * pi * (1.0 - pi);
        return ShannonMath.Erfc(Math.Abs(vObs - expectedRuns) / denom);
    }

    private static double[] ComputeAutocorrelation(ReadOnlySpan<byte> data, double mean, int maxLag)
    {
        double varianceSum = 0.0;
        for (int i = 0; i < data.Length; i++)
        {
            double x = data[i] - mean;
            varianceSum += x * x;
        }

        var result = new double[maxLag];
        if (varianceSum <= 0.0)
        {
            Array.Fill(result, 1.0);
            return result;
        }

        for (int lag = 1; lag <= maxLag; lag++)
        {
            if (lag >= data.Length)
            {
                result[lag - 1] = 0.0;
                continue;
            }

            double cov = 0.0;
            int limit = data.Length - lag;
            for (int i = 0; i < limit; i++)
            {
                cov += (data[i] - mean) * (data[i + lag] - mean);
            }

            result[lag - 1] = cov / varianceSum;
        }

        return result;
    }

    private static double ComputeZLibCompressionRatio(ReadOnlySpan<byte> data)
    {
        using var counter = new CountingWriteStream();
        using (var zlib = new ZLibStream(counter, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            zlib.Write(data);
        }

        return counter.BytesWritten / (double)data.Length;
    }

    private static (int Triplets, double ModZeroFrac, double KsStat, double KsP, double EmptyBinFrac) ComputeMarsagliaSpectralTest(
        ReadOnlySpan<byte> data)
    {
        int nWords = data.Length / 4;
        int nTri = Math.Min(MarsagliaMaxTriplets, nWords / 3);
        if (nTri <= 0)
        {
            return (0, 0.0, 0.0, 1.0, 1.0);
        }

        const double Scale = 1.0 / 2_147_483_648.0; // 2^-31
        const double RangeMin = -6.0;
        const double RangeMax = 10.0;
        const double InvBinWidth = MarsagliaHistogramBins / (RangeMax - RangeMin);

        double[] modRes = ArrayPool<double>.Shared.Rent(nTri);
        Span<int> hist = stackalloc int[MarsagliaHistogramBins];
        hist.Clear();

        try
        {
            int exactZeros = 0;
            for (int t = 0; t < nTri; t++)
            {
                int baseOff = t * 12;
                uint w0 = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(baseOff, 4)) & 0x7FFF_FFFFu;
                uint w1 = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(baseOff + 4, 4)) & 0x7FFF_FFFFu;
                uint w2 = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(baseOff + 8, 4)) & 0x7FFF_FFFFu;

                // Exact modular relation for IBM RANDU: (9*w0 - 6*w1 + w2) mod 2^31 == 0
                long r = (9L * w0 - 6L * w1 + w2) & 0x7FFF_FFFFL;
                if (r == 0)
                {
                    exactZeros++;
                }

                modRes[t] = r * Scale;

                double proj = 9.0 * (w0 * Scale) - 6.0 * (w1 * Scale) + (w2 * Scale);
                if (proj >= RangeMin && proj <= RangeMax)
                {
                    int bin = (int)((proj - RangeMin) * InvBinWidth);
                    if (bin >= MarsagliaHistogramBins) bin = MarsagliaHistogramBins - 1;
                    hist[bin]++;
                }
            }

            Array.Sort(modRes, 0, nTri);
            double dMax = 0.0;
            double invTri = 1.0 / nTri;
            for (int i = 0; i < nTri; i++)
            {
                double x = modRes[i];
                double dPlus = Math.Abs((i + 1) * invTri - x);
                double dMinus = Math.Abs(x - i * invTri);
                double d = dPlus > dMinus ? dPlus : dMinus;
                if (d > dMax)
                {
                    dMax = d;
                }
            }

            int emptyBins = 0;
            for (int b = 0; b < MarsagliaHistogramBins; b++)
            {
                if (hist[b] == 0)
                {
                    emptyBins++;
                }
            }

            double modZeroFrac = exactZeros * invTri;
            double ksP = ShannonMath.KolmogorovSurvival(dMax, nTri);
            double emptyBinFrac = emptyBins / (double)MarsagliaHistogramBins;
            return (nTri, modZeroFrac, dMax, ksP, emptyBinFrac);
        }
        finally
        {
            ArrayPool<double>.Shared.Return(modRes, clearArray: false);
        }
    }

    private sealed class CountingWriteStream : Stream
    {
        public long BytesWritten { get; private set; }
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => BytesWritten;
        public override long Position { get => BytesWritten; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => BytesWritten += count;
        public override void Write(ReadOnlySpan<byte> buffer) => BytesWritten += buffer.Length;
        public override void WriteByte(byte value) => BytesWritten++;
    }
}
