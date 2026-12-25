namespace Glacier.Shield.Core.Entropy;

using System;

/// <summary>
/// Streaming and batch implementation of NIST SP 800-90B Section 4.4 continuous health tests:
/// Repetition Count Test (RCT) and Adaptive Proportion Test (APT).
/// Thread-safety: single-writer instance; use separate instances per entropy source.
/// </summary>
public sealed class Sp80090BHealthMonitor
{
    /// <summary>
    /// Default target false-positive probability per test (<c>2^-20</c>), matching NIST SP 800-90B Section 4.4.
    /// </summary>
    public const double DefaultAlpha = 1.0 / 1_048_576.0;

    /// <summary>
    /// Standard SP 800-90B non-binary Adaptive Proportion Test window size.
    /// </summary>
    public const int DefaultByteWindowSize = 512;

    /// <summary>
    /// Standard SP 800-90B binary Adaptive Proportion Test window size.
    /// </summary>
    public const int DefaultBinaryWindowSize = 1024;

    private readonly double _alpha;
    private readonly double _assumedMinEntropy;
    private readonly int _windowSize;

    private bool _hasLastSample;
    private int _lastSample;
    private int _currentRunLength;
    private int _maxRunLength;
    private bool _rctFailed;

    private int _windowAnchor;
    private int _windowPosition;
    private int _windowMatchCount;
    private int _maxWindowCount;
    private bool _aptFailed;

    private int _samplesEvaluated;

    public Sp80090BHealthMonitor(
        double assumedMinEntropyPerSample = 6.0,
        double alpha = DefaultAlpha,
        int windowSize = DefaultByteWindowSize,
        bool isBinaryAlphabet = false)
    {
        double maxEntropy = isBinaryAlphabet ? 1.0 : 8.0;
        if (assumedMinEntropyPerSample <= 0.0 || assumedMinEntropyPerSample > maxEntropy || double.IsNaN(assumedMinEntropyPerSample))
        {
            throw new ArgumentOutOfRangeException(
                nameof(assumedMinEntropyPerSample),
                $"Assumed min-entropy must be in (0, {maxEntropy}].");
        }

        if (alpha <= 0.0 || alpha >= 1.0 || double.IsNaN(alpha))
        {
            throw new ArgumentOutOfRangeException(nameof(alpha), "Alpha must lie strictly in (0, 1).");
        }

        if (windowSize < 2)
        {
            throw new ArgumentOutOfRangeException(nameof(windowSize), "Window size must be at least 2.");
        }

        _assumedMinEntropy = assumedMinEntropyPerSample;
        _alpha = alpha;
        _windowSize = windowSize;

        RepetitionCutoff = ComputeRepetitionCutoff(assumedMinEntropyPerSample, alpha);
        AdaptiveCutoff = ShannonMath.ComputeAdaptiveProportionCutoff(windowSize, Math.Pow(2.0, -assumedMinEntropyPerSample), alpha);
    }

    public int RepetitionCutoff { get; }

    public int AdaptiveCutoff { get; }

    public int WindowSize => _windowSize;

    public double Alpha => _alpha;

    public double AssumedMinEntropyPerSample => _assumedMinEntropy;

    /// <summary>
    /// Computes the SP 800-90B Section 4.4.1 Repetition Count Test cutoff:
    /// <c>C = 1 + ceil(-log2(alpha) / H)</c>.
    /// </summary>
    public static int ComputeRepetitionCutoff(double assumedMinEntropyPerSample, double alpha = DefaultAlpha)
    {
        if (assumedMinEntropyPerSample <= 0.0 || double.IsNaN(assumedMinEntropyPerSample))
        {
            throw new ArgumentOutOfRangeException(nameof(assumedMinEntropyPerSample), "Assumed min-entropy must be strictly positive.");
        }

        if (alpha <= 0.0 || alpha >= 1.0 || double.IsNaN(alpha))
        {
            throw new ArgumentOutOfRangeException(nameof(alpha), "Alpha must lie strictly in (0, 1).");
        }

        double raw = 1.0 + Math.Ceiling(-Math.Log2(alpha) / assumedMinEntropyPerSample);
        return Math.Max(2, (int)Math.Min(raw, int.MaxValue));
    }

    /// <summary>
    /// Feeds a single byte (or binary symbol when configured as binary) into both RCT and APT.
    /// Returns <c>true</c> if both continuous health tests remain healthy.
    /// </summary>
    public bool Update(byte sample)
    {
        _samplesEvaluated++;

        // Repetition Count Test (SP 800-90B Section 4.4.1)
        if (!_hasLastSample)
        {
            _hasLastSample = true;
            _lastSample = sample;
            _currentRunLength = 1;
        }
        else if (sample == _lastSample)
        {
            _currentRunLength++;
            if (_currentRunLength >= RepetitionCutoff)
            {
                _rctFailed = true;
            }
        }
        else
        {
            _lastSample = sample;
            _currentRunLength = 1;
        }

        if (_currentRunLength > _maxRunLength)
        {
            _maxRunLength = _currentRunLength;
        }

        // Adaptive Proportion Test (SP 800-90B Section 4.4.2)
        if (_windowPosition == 0)
        {
            _windowAnchor = sample;
            _windowMatchCount = 1;
            _windowPosition = 1;
        }
        else
        {
            if (sample == _windowAnchor)
            {
                _windowMatchCount++;
                if (_windowMatchCount >= AdaptiveCutoff)
                {
                    _aptFailed = true;
                }
            }

            _windowPosition++;
            if (_windowPosition >= _windowSize)
            {
                _windowPosition = 0;
            }
        }

        if (_windowMatchCount > _maxWindowCount)
        {
            _maxWindowCount = _windowMatchCount;
        }

        return !_rctFailed && !_aptFailed;
    }

    /// <summary>
    /// Feeds a span of byte samples through the monitor without stopping on failure
    /// so exact maximum run and window counts are recorded.
    /// </summary>
    public bool Update(ReadOnlySpan<byte> samples)
    {
        foreach (byte b in samples)
        {
            Update(b);
        }

        return !_rctFailed && !_aptFailed;
    }

    public Sp80090BHealthResult GetResult() => new(
        RepetitionCountPassed: !_rctFailed,
        MaxRunLength: _maxRunLength,
        RepetitionCutoff: RepetitionCutoff,
        AdaptiveProportionPassed: !_aptFailed,
        MaxWindowCount: _maxWindowCount,
        AdaptiveCutoff: AdaptiveCutoff,
        WindowSize: _windowSize,
        Alpha: _alpha,
        AssumedMinEntropyPerSample: _assumedMinEntropy,
        SamplesEvaluated: _samplesEvaluated);

    public void Reset()
    {
        _hasLastSample = false;
        _lastSample = 0;
        _currentRunLength = 0;
        _maxRunLength = 0;
        _rctFailed = false;
        _windowAnchor = 0;
        _windowPosition = 0;
        _windowMatchCount = 0;
        _maxWindowCount = 0;
        _aptFailed = false;
        _samplesEvaluated = 0;
    }

    /// <summary>
    /// Evaluates a byte buffer using SP 800-90B RCT + APT health tests.
    /// </summary>
    public static Sp80090BHealthResult EvaluateBytes(
        ReadOnlySpan<byte> samples,
        double assumedMinEntropyBitsPerByte = 6.0,
        double alpha = DefaultAlpha,
        int windowSize = DefaultByteWindowSize)
    {
        var monitor = new Sp80090BHealthMonitor(assumedMinEntropyBitsPerByte, alpha, windowSize, isBinaryAlphabet: false);
        monitor.Update(samples);
        return monitor.GetResult();
    }

    /// <summary>
    /// Evaluates individual bits (MSB-first per byte) using SP 800-90B binary RCT + APT health tests.
    /// </summary>
    public static Sp80090BHealthResult EvaluateBits(
        ReadOnlySpan<byte> packedBytes,
        double assumedMinEntropyBitsPerBit = 0.75,
        double alpha = DefaultAlpha,
        int windowSize = DefaultBinaryWindowSize)
    {
        var monitor = new Sp80090BHealthMonitor(assumedMinEntropyBitsPerBit, alpha, windowSize, isBinaryAlphabet: true);
        foreach (byte b in packedBytes)
        {
            for (int shift = 7; shift >= 0; shift--)
            {
                monitor.Update((byte)((b >> shift) & 1));
            }
        }

        return monitor.GetResult();
    }
}
