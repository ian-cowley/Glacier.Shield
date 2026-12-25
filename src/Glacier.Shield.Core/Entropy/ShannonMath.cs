namespace Glacier.Shield.Core.Entropy;

using System;

/// <summary>
/// Dependency-free double-precision special functions for cryptographic entropy testing:
/// Lanczos log-gamma, regularized incomplete gamma (chi-square survival and erfc),
/// dual-branch Kolmogorov-Smirnov survival, and exact log-space binomial tail cutoffs.
/// </summary>
internal static class ShannonMath
{
    private const int GammaMaxIterations = 500;
    private const double GammaEpsilon = 1e-14;
    private const double Tiny = 1e-300;
    private const double LanczosG = 7.0;

    private static readonly double[] LanczosCoefficients =
    [
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7
    ];

    public static double LogGamma(double z)
    {
        if (z <= 0.0 || double.IsNaN(z))
        {
            throw new ArgumentOutOfRangeException(nameof(z), "LogGamma argument must be strictly positive.");
        }

        if (z < 0.5)
        {
            // Euler reflection formula: Gamma(z) * Gamma(1 - z) = pi / sin(pi * z)
            return Math.Log(Math.PI / Math.Sin(Math.PI * z)) - LogGamma(1.0 - z);
        }

        double x = LanczosCoefficients[0];
        double zm1 = z - 1.0;
        for (int i = 1; i < LanczosCoefficients.Length; i++)
        {
            x += LanczosCoefficients[i] / (zm1 + i);
        }

        double t = zm1 + LanczosG + 0.5;
        return 0.5 * Math.Log(2.0 * Math.PI) + (zm1 + 0.5) * Math.Log(t) - t + Math.Log(x);
    }

    public static double GammaUpperRegularized(double a, double x)
    {
        if (a <= 0.0 || double.IsNaN(a))
        {
            throw new ArgumentOutOfRangeException(nameof(a), "Shape parameter must be strictly positive.");
        }

        if (x < 0.0 || double.IsNaN(x))
        {
            throw new ArgumentOutOfRangeException(nameof(x), "Argument must be non-negative.");
        }

        if (x == 0.0)
        {
            return 1.0;
        }

        if (double.IsPositiveInfinity(x))
        {
            return 0.0;
        }

        double logPrefix = -x + a * Math.Log(x) - LogGamma(a);
        if (x < a + 1.0)
        {
            // Series expansion for lower regularized gamma P(a, x), then Q = 1 - P.
            double sum = 1.0 / a;
            double term = sum;
            double ap = a;
            for (int n = 1; n <= GammaMaxIterations; n++)
            {
                ap += 1.0;
                term *= x / ap;
                sum += term;
                if (Math.Abs(term) <= Math.Abs(sum) * GammaEpsilon)
                {
                    break;
                }
            }

            if (logPrefix < -745.0)
            {
                return 1.0;
            }

            double p = sum * Math.Exp(logPrefix);
            return Math.Clamp(1.0 - p, 0.0, 1.0);
        }
        else
        {
            // Modified Lentz continued fraction for upper regularized gamma Q(a, x).
            if (logPrefix < -745.0)
            {
                return 0.0;
            }

            double b = x + 1.0 - a;
            double c = 1.0 / Tiny;
            double d = 1.0 / (Math.Abs(b) < Tiny ? Tiny : b);
            double h = d;

            for (int i = 1; i <= GammaMaxIterations; i++)
            {
                double an = -i * (i - a);
                b += 2.0;
                d = an * d + b;
                if (Math.Abs(d) < Tiny) d = Tiny;
                c = b + an / c;
                if (Math.Abs(c) < Tiny) c = Tiny;
                d = 1.0 / d;
                double delta = d * c;
                h *= delta;
                if (Math.Abs(delta - 1.0) <= GammaEpsilon)
                {
                    break;
                }
            }

            return Math.Clamp(h * Math.Exp(logPrefix), 0.0, 1.0);
        }
    }

    public static double Erfc(double x)
    {
        if (double.IsNaN(x))
        {
            return double.NaN;
        }

        if (x == 0.0)
        {
            return 1.0;
        }

        if (x < 0.0)
        {
            return 2.0 - Erfc(-x);
        }

        // For x >= 0: erfc(x) = Q(1/2, x^2)
        double z = x * x;
        if (z > 745.0)
        {
            return 0.0;
        }

        return GammaUpperRegularized(0.5, z);
    }

    public static double ChiSquareSurvival(double chiSquareStat, double degreesOfFreedom)
    {
        if (degreesOfFreedom <= 0.0 || double.IsNaN(degreesOfFreedom))
        {
            throw new ArgumentOutOfRangeException(nameof(degreesOfFreedom), "Degrees of freedom must be positive.");
        }

        if (double.IsNaN(chiSquareStat))
        {
            return double.NaN;
        }

        if (chiSquareStat <= 0.0)
        {
            return 1.0;
        }

        return GammaUpperRegularized(degreesOfFreedom * 0.5, chiSquareStat * 0.5);
    }

    /// <summary>
    /// Computes the two-sided one-sample Kolmogorov-Smirnov survival probability
    /// using Stephens' (1970) effective sample-size scaling and dual theta series
    /// to avoid cancellation across the full domain.
    /// </summary>
    public static double KolmogorovSurvival(double dStat, int sampleCount)
    {
        if (sampleCount <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sampleCount), "Sample count must be positive.");
        }

        if (double.IsNaN(dStat))
        {
            return double.NaN;
        }

        if (dStat <= 0.0)
        {
            return 1.0;
        }

        if (dStat >= 1.0)
        {
            return 0.0;
        }

        double sqrtN = Math.Sqrt(sampleCount);
        double lambda = (sqrtN + 0.12 + 0.11 / sqrtN) * dStat;

        if (lambda < 0.05)
        {
            return 1.0;
        }

        if (lambda > 19.0)
        {
            return 0.0;
        }

        if (lambda < 0.5)
        {
            // Jacobi dual CDF: P_KS(lambda) = sqrt(2*pi)/lambda * sum_{k=1..inf} exp(-(2k-1)^2 * pi^2 / (8 * lambda^2))
            double coeff = -Math.PI * Math.PI / (8.0 * lambda * lambda);
            double sum = 0.0;
            for (int k = 1; k <= 100; k++)
            {
                int odd = 2 * k - 1;
                double expArg = coeff * odd * odd;
                if (expArg < -745.0)
                {
                    break;
                }

                double term = Math.Exp(expArg);
                sum += term;
                if (term <= sum * 1e-15)
                {
                    break;
                }
            }

            double cdf = (Math.Sqrt(2.0 * Math.PI) / lambda) * sum;
            return Math.Clamp(1.0 - cdf, 0.0, 1.0);
        }

        // Standard alternating survival series: Q_KS(lambda) = 2 * sum_{j=1..inf} (-1)^(j-1) * exp(-2 * j^2 * lambda^2)
        double a2 = -2.0 * lambda * lambda;
        double sumSurv = 0.0;
        double sign = 1.0;
        for (int j = 1; j <= 100; j++)
        {
            double expArg = a2 * j * j;
            if (expArg < -745.0)
            {
                break;
            }

            double term = sign * Math.Exp(expArg);
            sumSurv += term;
            sign = -sign;
            if (Math.Abs(term) <= Math.Abs(sumSurv) * 1e-15)
            {
                break;
            }
        }

        return Math.Clamp(2.0 * sumSurv, 0.0, 1.0);
    }

    /// <summary>
    /// Computes the smallest cutoff <c>c</c> such that for an anchor match count <c>B = 1 + X</c>
    /// with <c>X ~ Binomial(windowSize - 1, p)</c>, <c>P(B &gt;= c) &lt;= alpha</c>
    /// (NIST SP 800-90B Section 4.4.2).
    /// </summary>
    public static int ComputeAdaptiveProportionCutoff(int windowSize, double matchProbability, double alpha)
    {
        if (windowSize < 2)
        {
            throw new ArgumentOutOfRangeException(nameof(windowSize), "Window size must be at least 2.");
        }

        if (matchProbability <= 0.0 || matchProbability >= 1.0 || double.IsNaN(matchProbability))
        {
            throw new ArgumentOutOfRangeException(nameof(matchProbability), "Match probability must lie strictly in (0, 1).");
        }

        if (alpha <= 0.0 || alpha >= 1.0 || double.IsNaN(alpha))
        {
            throw new ArgumentOutOfRangeException(nameof(alpha), "False positive rate alpha must lie strictly in (0, 1).");
        }

        int n = windowSize - 1;
        double logN = LogGamma(n + 1.0);
        double logP = Math.Log(matchProbability);
        double logQ = Math.Log(1.0 - matchProbability);

        double logTail = double.NegativeInfinity;
        double logAlpha = Math.Log(alpha);
        int smallestFailingK = n + 1;

        for (int k = n; k >= 0; k--)
        {
            double logPmf = logN - LogGamma(k + 1.0) - LogGamma(n - k + 1.0) + k * logP + (n - k) * logQ;
            double nextLogTail = LogAddExp(logTail, logPmf);
            if (nextLogTail > logAlpha)
            {
                break;
            }

            logTail = nextLogTail;
            smallestFailingK = k;
        }

        // Total count includes the anchor sample (+1).
        return smallestFailingK + 1;
    }

    private static double LogAddExp(double a, double b)
    {
        if (double.IsNegativeInfinity(a)) return b;
        if (double.IsNegativeInfinity(b)) return a;
        if (a < b) (a, b) = (b, a);
        double diff = b - a;
        if (diff < -745.0) return a;
        return a + Math.Log(1.0 + Math.Exp(diff));
    }
}
