namespace Glacier.Shield.Core.Entropy;

using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;

/// <summary>
/// Defense-in-depth hybrid entropy seeder combining the OS CSPRNG (keyed as the authoritative
/// PRF key) with SHA-256-conditioned QPC and optional multi-core cache-coherency race jitter.
/// </summary>
/// <remarks>
/// By construction, <c>PRK = HMAC-SHA256(key = osCsprngSeed, msg = domain || SHA256(jitter))</c>
/// followed by SP 800-108 counter-mode HMAC-SHA256 expansion. Even if the auxiliary jitter
/// input is constant or adversarially controlled, output security never degrades below the
/// OS CSPRNG. All intermediate buffers are scrubbed via <see cref="CryptographicOperations.ZeroMemory"/>.
/// </remarks>
public static class HybridEntropySeeder
{
    public const int OsSeedBytes = 32;
    public const int DefaultConditioningRatio = 8;
    public const int MinimumConditioningRatio = 4;
    public const int MaxRawJitterBytes = 65_536;
    public const int MaxConditioningRatio = MaxRawJitterBytes / 32;

    private static readonly byte[] JitterConditionDomain = "Glacier.Shield.JitterCondition.v1\0"u8.ToArray();
    private static readonly byte[] ExtractDomain = "Glacier.Shield.HybridSeed.Extract.v1\0"u8.ToArray();
    private static readonly byte[] ExpandDomain = "Glacier.Shield.HybridSeed.Expand.v1\0"u8.ToArray();

    /// <summary>
    /// Fills <paramref name="destination"/> with hybrid-conditioned cryptographic bytes and
    /// returns non-secret attestation metadata (no raw seed or jitter bytes are retained).
    /// </summary>
    public static HybridEntropyAttestation Fill(
        Span<byte> destination,
        bool includeThreadRaceJitter = false,
        int conditioningRatio = DefaultConditioningRatio)
    {
        if (conditioningRatio < MinimumConditioningRatio || conditioningRatio > MaxConditioningRatio)
        {
            throw new ArgumentOutOfRangeException(
                nameof(conditioningRatio),
                $"Conditioning ratio must be between {MinimumConditioningRatio}:1 and {MaxConditioningRatio}:1.");
        }

        if (destination.IsEmpty)
        {
            return new HybridEntropyAttestation(
                GeneratedAtUtc: DateTimeOffset.UtcNow,
                RequestedBytes: 0,
                OsCsprngSeedBytes: 0,
                RawJitterBytesHarvested: 0,
                ConditioningRatio: conditioningRatio,
                UsedThreadRaceJitter: includeThreadRaceJitter,
                ElapsedMs: 0.0,
                JitterHealthPassed: true,
                MaxJitterRunLength: 0,
                JitterRepetitionCutoff: Sp80090BHealthMonitor.ComputeRepetitionCutoff(1.0));
        }

        var sw = Stopwatch.StartNew();
        int rawJitterLen = Math.Clamp(checked(32 * conditioningRatio), 128, MaxRawJitterBytes);
        byte[] osSeed = new byte[OsSeedBytes];
        byte[] rawJitter = new byte[rawJitterLen];

        try
        {
            RandomNumberGenerator.Fill(osSeed);
            HarvestJitter(rawJitter, includeThreadRaceJitter);

            // Evaluate auxiliary jitter health for telemetry only; never blocks or replaces OS CSPRNG.
            Sp80090BHealthResult jitterHealth = Sp80090BHealthMonitor.EvaluateBytes(
                rawJitter,
                assumedMinEntropyBitsPerByte: 1.0);

            Mix(osSeed, rawJitter, destination);
            sw.Stop();

            return new HybridEntropyAttestation(
                GeneratedAtUtc: DateTimeOffset.UtcNow,
                RequestedBytes: destination.Length,
                OsCsprngSeedBytes: OsSeedBytes,
                RawJitterBytesHarvested: rawJitterLen,
                ConditioningRatio: conditioningRatio,
                UsedThreadRaceJitter: includeThreadRaceJitter,
                ElapsedMs: sw.Elapsed.TotalMilliseconds,
                JitterHealthPassed: jitterHealth.Passed,
                MaxJitterRunLength: jitterHealth.MaxRunLength,
                JitterRepetitionCutoff: jitterHealth.RepetitionCutoff);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(osSeed);
            CryptographicOperations.ZeroMemory(rawJitter);
        }
    }

    /// <summary>
    /// Allocates and fills a byte array of length <paramref name="byteCount"/> with
    /// hybrid-conditioned entropy, returning non-secret metadata via <paramref name="attestation"/>.
    /// </summary>
    public static byte[] CreateSeed(
        int byteCount,
        out HybridEntropyAttestation attestation,
        bool includeThreadRaceJitter = false,
        int conditioningRatio = DefaultConditioningRatio)
    {
        if (byteCount < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(byteCount), "Byte count must be non-negative.");
        }

        byte[] output = byteCount == 0 ? Array.Empty<byte>() : new byte[byteCount];
        attestation = Fill(output, includeThreadRaceJitter, conditioningRatio);
        return output;
    }

    /// <summary>
    /// Deterministic PRF mixer exposed internally for unit tests proving that:
    /// (a) constant/adversarial jitter never weakens the OS CSPRNG key, and
    /// (b) distinct jitter alters output even under identical OS seed input.
    /// </summary>
    internal static void Mix(ReadOnlySpan<byte> osSeed, ReadOnlySpan<byte> rawJitter, Span<byte> destination)
    {
        if (osSeed.IsEmpty)
        {
            throw new ArgumentException("OS CSPRNG seed cannot be empty.", nameof(osSeed));
        }

        Span<byte> jitterDigest = stackalloc byte[32];
        Span<byte> extractInput = stackalloc byte[ExtractDomain.Length + 32];
        Span<byte> prk = stackalloc byte[32];
        Span<byte> expandInput = stackalloc byte[ExpandDomain.Length + 8];
        Span<byte> block = stackalloc byte[32];

        try
        {
            using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                sha.AppendData(JitterConditionDomain);
                sha.AppendData(rawJitter);
                sha.GetHashAndReset(jitterDigest);
            }

            ExtractDomain.CopyTo(extractInput);
            jitterDigest.CopyTo(extractInput.Slice(ExtractDomain.Length, 32));
            HMACSHA256.HashData(osSeed, extractInput, prk);

            ExpandDomain.CopyTo(expandInput);
            BinaryPrimitives.WriteUInt32BigEndian(expandInput.Slice(ExpandDomain.Length + 4, 4), (uint)destination.Length);

            int produced = 0;
            uint counter = 1;
            while (produced < destination.Length)
            {
                BinaryPrimitives.WriteUInt32BigEndian(expandInput.Slice(ExpandDomain.Length, 4), counter++);
                HMACSHA256.HashData(prk, expandInput, block);
                int take = Math.Min(32, destination.Length - produced);
                block[..take].CopyTo(destination.Slice(produced, take));
                produced += take;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jitterDigest);
            CryptographicOperations.ZeroMemory(extractInput);
            CryptographicOperations.ZeroMemory(prk);
            CryptographicOperations.ZeroMemory(expandInput);
            CryptographicOperations.ZeroMemory(block);
        }
    }

    private static void HarvestJitter(Span<byte> rawJitter, bool includeThreadRace)
    {
        long prevTs = Stopwatch.GetTimestamp();
        ulong sink = 0x9E37_79B9_7F4A_7C15UL;

        if (!includeThreadRace)
        {
            for (int i = 0; i < rawJitter.Length; i++)
            {
                byte b = 0;
                for (int bit = 0; bit < 8; bit++)
                {
                    sink = PerturbPipeline(sink, (uint)(i * 8 + bit));
                    long curTs = Stopwatch.GetTimestamp();
                    long delta = curTs - prevTs;
                    prevTs = curTs;
                    byte folded = (byte)(((delta ^ (delta >> 1) ^ (delta >> 3)) & 1L));
                    b = (byte)((b << 1) | folded);
                }

                rawJitter[i] = b;
            }

            // Mix final sink byte back in so optimizing compilers cannot prove the loop dead.
            if (!rawJitter.IsEmpty)
            {
                rawJitter[0] ^= (byte)(sink & 0xFF);
            }

            return;
        }

        // Optional 2-thread shared-counter cache-coherency bounce folded with QPC timestamps.
        var race = new RaceState();
        var t1 = new Thread(static s => ((RaceState)s!).Spin()) { IsBackground = true, Name = "Glacier.Shield.JitterRace1" };
        var t2 = new Thread(static s => ((RaceState)s!).Spin()) { IsBackground = true, Name = "Glacier.Shield.JitterRace2" };
        t1.Start(race);
        t2.Start(race);

        try
        {
            Thread.SpinWait(2_000);
            long prevRace = Volatile.Read(ref race.Counter);
            for (int i = 0; i < rawJitter.Length; i++)
            {
                byte b = 0;
                for (int bit = 0; bit < 8; bit++)
                {
                    sink = PerturbPipeline(sink, (uint)(i * 8 + bit));
                    long curTs = Stopwatch.GetTimestamp();
                    long curRace = Volatile.Read(ref race.Counter);
                    long dTs = curTs - prevTs;
                    long dRace = curRace - prevRace;
                    prevTs = curTs;
                    prevRace = curRace;
                    byte folded = (byte)(((dTs ^ (dTs >> 1)) ^ (dRace ^ (dRace >> 1))) & 1L);
                    b = (byte)((b << 1) | folded);
                }

                rawJitter[i] = b;
            }

            if (!rawJitter.IsEmpty)
            {
                rawJitter[0] ^= (byte)(sink & 0xFF);
            }
        }
        finally
        {
            Volatile.Write(ref race.Stop, 1);
            t1.Join();
            t2.Join();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static ulong PerturbPipeline(ulong state, uint step)
    {
        for (int k = 0; k < 20; k++)
        {
            state = unchecked(state * 6_364_136_223_846_793_005UL + step + (ulong)k + 1UL);
        }

        return state;
    }

    private sealed class RaceState
    {
        public long Counter;
        public int Stop;

        public void Spin()
        {
            while (Volatile.Read(ref Stop) == 0)
            {
                Volatile.Write(ref Counter, unchecked(Volatile.Read(ref Counter) + 1));
            }
        }
    }
}
