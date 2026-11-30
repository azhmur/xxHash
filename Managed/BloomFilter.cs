using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace XXHash.Managed;

// A C# port of FastLocalBloomImpl and BloomMath from RocksDB's util/bloom_impl.h
// (https://github.com/facebook/rocksdb/blob/main/util/bloom_impl.h), modified for .NET: keys are
// hashed with XXH3, and serialization, union, intersection and population count are added.
//
// Original code: Copyright (c) 2019-present, Facebook, Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0 (RocksDB is dual-licensed under GPLv2 and
// Apache 2.0; this file uses it under Apache 2.0). See THIRD-PARTY-NOTICES.txt in the repository
// root for the full license text.
public sealed class BloomFilter
{
    public static readonly Vector256<uint> Multipliers = Vector256.Create(0x00000001, 0x9e3779b9, 0xe35e67b1, 0x734297e9, 0x35fbe861, 0xdeb7c719, 0x448b211, 0x3459b749);
    public static readonly Vector256<int> ZeroToSeven = Vector256.Create(0, 1, 2, 3, 4, 5, 6, 7);

    private readonly byte[] data;
    private readonly int numberOfProbes;
    private readonly ulong seed;

    public BloomFilter(int millibitsPerKey, int sizeInBytes, ulong seed = 0)
    {
        // Every hash maps to a whole 64-byte line, so the filter needs at least one line, and rounding
        // up to a multiple of 64 must not overflow int.
        if (sizeInBytes <= 0 || sizeInBytes > (Array.MaxLength & ~63))
        {
            throw new ArgumentOutOfRangeException(nameof(sizeInBytes), sizeInBytes, $"Size should be between 1 and {Array.MaxLength & ~63} bytes");
        }

        var lines = sizeInBytes >> 6;

        sizeInBytes = sizeInBytes != lines << 6
            ? (lines + 1) << 6
            : sizeInBytes;

        this.data = new byte[sizeInBytes];
        this.numberOfProbes = ChooseNumProbes(millibitsPerKey);
        this.seed = seed;
    }

    public BloomFilter(byte[] block, int numberOfProbes, ulong seed = 0)
    {
        if (block.Length == 0)
        {
            throw new ArgumentException("Block size should be larger than 0", nameof(block));
        }

        if (block.Length % (1 << 6) != 0)
        {
            throw new ArgumentException("Block size should be aligned to 512 bits line", nameof(block));
        }

        if (numberOfProbes <= 0)
        {
            throw new ArgumentException("Number of probes should be positive", nameof(numberOfProbes));
        }

        this.data = block;
        this.numberOfProbes = numberOfProbes;
        this.seed = seed;
    }

    public BloomFilter(BloomFilter other)
    {
        this.data = other.Data.ToArray();
        this.numberOfProbes = other.NumberOfProbes;
        this.seed = other.Seed;
    }

    public int SizeInBytes => this.data.Length;

    public int SizeInBits => this.data.Length * 8;

    public ulong Seed => this.seed;

    public byte[] Data => this.data;

    public int NumberOfProbes => this.numberOfProbes;

    public string ToHexString() => BitConverter.ToString(this.data);

    public ulong ToFingerprint64() => XXHash3.XXH3_64(this.data, this.seed);

    public XXH128Hash ToFingerprint128() => XXHash3.XXH3_128(this.data, this.seed);

    public void Clear()
    {
        this.data.AsSpan().Fill(0);
    }

    public int PopCount()
    {
        var dataAsUlong = MemoryMarshal.Cast<byte, ulong>(this.data);

        var counter = 0;

        foreach (var item in dataAsUlong)
        {
            counter += BitOperations.PopCount(item);
        }

        return counter;
    }

    public void Intersect(BloomFilter other)
    {
        if (this.SizeInBytes != other.SizeInBytes)
        {
            throw new ArgumentException("Size of filters should match", nameof(other));
        }

        if (this.Seed != other.Seed)
        {
            throw new ArgumentException("Seed of filters should match", nameof(other));
        }

        if (this.numberOfProbes != other.numberOfProbes)
        {
            throw new ArgumentException("Number of probes of filters should match", nameof(other));
        }

        CombineLines(this.data, other.data, union: false);
    }

    public void Union(BloomFilter other)
    {
        if (this.SizeInBytes != other.SizeInBytes)
        {
            throw new ArgumentException("Size of filters should match", nameof(other));
        }

        if (this.Seed != other.Seed)
        {
            throw new ArgumentException("Seed of filters should match", nameof(other));
        }

        if (this.numberOfProbes != other.numberOfProbes)
        {
            throw new ArgumentException("Number of probes of filters should match", nameof(other));
        }

        CombineLines(this.data, other.data, union: true);
    }

    // Combines source into target one 64-byte line at a time; both arrays have the same length, which is a
    // multiple of 64. Inlined with a constant 'union', so the operator choice is folded away.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CombineLines(byte[] target, byte[] source, bool union)
    {
        ref byte t = ref MemoryMarshal.GetArrayDataReference(target);
        ref byte s = ref MemoryMarshal.GetArrayDataReference(source);

        for (nuint i = 0; i < (nuint)target.Length; i += 64)
        {
            if (Vector512.IsHardwareAccelerated)
            {
                var a = Vector512.LoadUnsafe(ref t, i);
                var b = Vector512.LoadUnsafe(ref s, i);
                (union ? a | b : a & b).StoreUnsafe(ref t, i);
            }
            else if (Vector256.IsHardwareAccelerated)
            {
                for (nuint j = i; j < i + 64; j += 32)
                {
                    var a = Vector256.LoadUnsafe(ref t, j);
                    var b = Vector256.LoadUnsafe(ref s, j);
                    (union ? a | b : a & b).StoreUnsafe(ref t, j);
                }
            }
            else if (Vector128.IsHardwareAccelerated)
            {
                for (nuint j = i; j < i + 64; j += 16)
                {
                    var a = Vector128.LoadUnsafe(ref t, j);
                    var b = Vector128.LoadUnsafe(ref s, j);
                    (union ? a | b : a & b).StoreUnsafe(ref t, j);
                }
            }
            else
            {
                for (nuint j = i; j < i + 64; j += sizeof(ulong))
                {
                    ref ulong a = ref Unsafe.As<byte, ulong>(ref Unsafe.Add(ref t, j));
                    var b = Unsafe.As<byte, ulong>(ref Unsafe.Add(ref s, j));
                    a = union ? a | b : a & b;
                }
            }
        }
    }

    public void LoadData(byte[] data)
    {
        if (data.Length != this.data.Length)
        {
            throw new ArgumentException("Data length doesn't match filter size", nameof(data));
        }

        data.CopyTo(this.data, 0);
    }

    public void LoadData(ReadOnlySpan<byte> data)
    {
        if (data.Length != this.data.Length)
        {
            throw new ArgumentException("Data length doesn't match filter size", nameof(data));
        }

        data.CopyTo(this.data.AsSpan());
    }

    public byte[] SaveData()
    {
        return this.data.ToArray();
    }

    public void AddHash(string str)
    {
        var (hash1, hash2) = GetHash(str);

        AddHash(hash1, hash2);
    }

    public void AddHash(ReadOnlySpan<char> str)
    {
        var (hash1, hash2) = GetHash(str);

        AddHash(hash1, hash2);
    }

    public void AddHash(ReadOnlySpan<byte> data)
    {
        var (hash1, hash2) = GetHash(data);

        AddHash(hash1, hash2);
    }

    // ignores seed value, but can store any data
    public void AddHash(uint h1, uint h2)
    {
        AddHash(h1, h2, (uint)this.data.Length, this.numberOfProbes, ref MemoryMarshal.GetArrayDataReference(this.data));
    }

    public bool HashMayMatch(string str)
    {
        var (hash1, hash2) = GetHash(str);

        return HashMayMatch(hash1, hash2);
    }

    public bool HashMayMatch(ReadOnlySpan<char> str)
    {
        var (hash1, hash2) = GetHash(str);

        return HashMayMatch(hash1, hash2);
    }

    public bool HashMayMatch(ReadOnlySpan<byte> data)
    {
        var (hash1, hash2) = GetHash(data);

        return HashMayMatch(hash1, hash2);
    }

    public bool HashMayMatch(uint h1, uint h2)
    {
        return HashMayMatch(h1, h2, (uint)this.data.Length, this.numberOfProbes, ref MemoryMarshal.GetArrayDataReference(this.data));
    }

    // False positive rate of a standard Bloom filter, for given ratio of
    // filter memory bits to added keys, and number of probes per operation.
    // (The false positive rate is effectively independent of scale, assuming
    // the implementation scales OK.)

    public static double StandardFpRate(double bits_per_key, int num_probes) 
        => Math.Pow(1.0 - Math.Exp(-num_probes / bits_per_key), num_probes);

    // False positive rate of a "blocked"/"shareded"/"cache-local" Bloom filter,
    // for given ratio of filter memory bits to added keys, number of probes per
    // operation (all within the given block or cache line size), and block or
    // cache line size.

    public static double CacheLocalFpRate(double bits_per_key, int num_probes, int cache_line_bits)
    {
        if (bits_per_key <= 0.0)
        {
            // Fix a discontinuity
            return 1.0;
        }
        double keys_per_cache_line = cache_line_bits / bits_per_key;
        double keys_stddev = Math.Sqrt(keys_per_cache_line);
        double crowded_fp = StandardFpRate(
            cache_line_bits / (keys_per_cache_line + keys_stddev), num_probes);
        double uncrowded_fp = StandardFpRate(
            cache_line_bits / (keys_per_cache_line - keys_stddev), num_probes);
        return (crowded_fp + uncrowded_fp) / 2;
    }

    // False positive rate of querying a new item against `num_keys` items, all
    // hashed to `fingerprint_bits` bits. (This assumes the fingerprint hashes
    // themselves are stored losslessly. See Section 4 of
    // http://www.ccs.neu.edu/home/pete/pub/bloom-filters-verification.pdf)

    public static double FingerprintFpRate(ulong num_keys, int fingerprint_bits)
    {
        double inv_fingerprint_space = Math.Pow(0.5, fingerprint_bits);

        double base_estimate = num_keys * inv_fingerprint_space;

        if (base_estimate > 0.0001)
        {
            return 1.0 - Math.Exp(-base_estimate);
        }
        else
        {
            return base_estimate - (base_estimate * base_estimate * 0.5);
        }
    }

    // Returns the probably of either of two independent(-ish) events
    // happening, given their probabilities. (This is useful for combining
    // results from StandardFpRate or CacheLocalFpRate with FingerprintFpRate
    // for a hash-efficient Bloom filter's FP rate. See Section 4 of
    // http://www.ccs.neu.edu/home/pete/pub/bloom-filters-verification.pdf)

    public static double IndependentProbabilitySum(double rate1, double rate2) 
        => rate1 + rate2 - (rate1 * rate2);

    // NOTE: this has only been validated to enough accuracy for producing
    // reasonable warnings / user feedback, not for making functional decisions.

    public static double EstimatedFpRate(ulong keys, ulong bytes, int num_probes, int hash_bits) => 
        IndependentProbabilitySum(
            CacheLocalFpRate(8.0 * bytes / keys, num_probes, 512),
            FingerprintFpRate(keys, hash_bits));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int ChooseNumProbes(int millibitsPerKey) => 
        millibitsPerKey switch
    {
        <= 2080 => 1,
        <= 3580 => 2,
        <= 5100 => 3,
        <= 6640 => 4,
        <= 8300 => 5,
        <= 10070 => 6,
        <= 11720 => 7,
        <= 14001 => 8,
        <= 16050 => 9,
        <= 18300 => 10,
        <= 22001 => 11,
        <= 25501 => 12,
        > 50000 => 24,
        _ => (millibitsPerKey - 1) / 2000 - 1
    };

    // ignore implementation details, gives better rate than the real one
    public static (int sizeInBytes, int millibitsPerKey) GenericSizeEstimation(int numberOfItems, double fpRate)
    {
        var sizeInBits = (long)Math.Ceiling(numberOfItems * Math.Log(fpRate) / Math.Log(1 / Math.Pow(2, Math.Log(2))));
        var millibitsPerKey = (int)Math.Round(sizeInBits * 1000.0 / numberOfItems);

        return ((int)((sizeInBits + 7) / 8), millibitsPerKey);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AddHash(uint h1, uint h2, uint len_bytes, int num_probes, ref byte data)
    {
        var bytes_to_cache_line = FastRange32(len_bytes >> 6, h1) << 6;
        AddHashPrepared(h2, num_probes, ref Unsafe.Add(ref data, bytes_to_cache_line));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AddHashPrepared(uint h2, int num_probes, ref byte data_at_cache_line)
    {
        uint h = h2;
        for (int i = 0; i < num_probes; ++i) 
        {
            uint bitpos = h >> (32 - 9);
            ref var data = ref Unsafe.Add(ref data_at_cache_line, bitpos >> 3);
            data |= (byte)(1 << (byte)(bitpos & 7));
            h *= 0x9e3779b9;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    static unsafe void PrepareHash(uint h1, uint len_bytes, ref byte data, out uint bytes_to_cache_line) 
    {
        bytes_to_cache_line = FastRange32(len_bytes >> 6, h1) << 6;
        if (Sse.IsSupported)
        {
            Sse.Prefetch1(Unsafe.AsPointer(ref Unsafe.Add(ref data, bytes_to_cache_line)));
            Sse.Prefetch1(Unsafe.AsPointer(ref Unsafe.Add(ref data, bytes_to_cache_line + 63)));
        }
    }

    static uint FastRange32(uint hash, uint range)
    {
        var product = (ulong)range * hash;
        return (uint)(product >> 32);
    }

    static bool HashMayMatch(uint h1, uint h2, uint len_bytes, int num_probes, ref byte data)
    {
        uint bytes_to_cache_line = FastRange32(len_bytes >> 6, h1) << 6;
        return HashMayMatchPrepared(h2, num_probes, ref Unsafe.Add(ref data, bytes_to_cache_line));
    }

    static unsafe bool HashMayMatchPrepared(uint h2, int num_probes, ref byte data_at_cache_line)
    {
        uint h = h2;

        if (!Avx2.IsSupported)
        {
            for (int i = 0; i < num_probes; ++i)
            {
                int bitpos = (int)(h >> (32 - 9));

                if ((Unsafe.Add(ref data_at_cache_line, bitpos >> 3) & (byte)(1 << (bitpos & 7))) == 0)
                {
                    return false;
                }

                h *= 0x9e3779b9;
            }

            return true;
        }
        else
        {
            int rem_probes = num_probes;
            while (true)
            {
                var hash_vector = Vector256.Create(h);
                hash_vector = Avx2.MultiplyLow(hash_vector, Vector256.Create(0x00000001, 0x9e3779b9, 0xe35e67b1, 0x734297e9, 0x35fbe861, 0xdeb7c719, 0x448b211, 0x3459b749));
                var word_addresses = Avx2.ShiftRightLogical(hash_vector, 28);
                var lower = Vector256.LoadUnsafe(ref Unsafe.As<byte, uint>(ref data_at_cache_line));
                var upper = Vector256.LoadUnsafe(ref Unsafe.As<byte, uint>(ref data_at_cache_line), 8);
                lower = Avx2.PermuteVar8x32(lower, word_addresses);
                upper = Avx2.PermuteVar8x32(upper, word_addresses);
                var upper_lower_selector = Avx2.ShiftRightArithmetic(hash_vector.AsInt32(), 31).AsUInt32();
                var value_vector = Avx2.BlendVariable(lower, upper, upper_lower_selector);
                var k_selector = Avx2.Subtract(Vector256.Create(0, 1, 2, 3, 4, 5, 6, 7), Vector256.Create(rem_probes));
                k_selector = Avx2.ShiftRightLogical(k_selector, 31);
                var bit_addresses = Avx2.ShiftLeftLogical(hash_vector, 4);
                bit_addresses = Avx2.ShiftRightLogical(bit_addresses, 27);
                var bit_mask = Avx2.ShiftLeftLogicalVariable(k_selector, bit_addresses.AsUInt32()).AsUInt32();
                var match = Avx.TestC(value_vector, bit_mask);

                if (rem_probes <= 8)
                {
                    return match;
                }
                else if (!match)
                {
                    return false;
                }

                h *= 0xab25f4c1;
                rem_probes -= 8;
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private (uint hash1, uint hash2) GetHash(string str)
    {
        var hash64 = XXHash3.XXH3_64(str, this.seed);
        var hash1 = (uint)hash64;
        var hash2 = (uint)(hash64 >> 32);

        return (hash1, hash2);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private (uint hash1, uint hash2) GetHash(ReadOnlySpan<char> str)
    {
        var hash64 = XXHash3.XXH3_64(str, this.seed);
        var hash1 = (uint)hash64;
        var hash2 = (uint)(hash64 >> 32);

        return (hash1, hash2);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private (uint hash1, uint hash2) GetHash(ReadOnlySpan<byte> data)
    {
        var hash64 = XXHash3.XXH3_64(data, this.seed);
        var hash1 = (uint)hash64;
        var hash2 = (uint)(hash64 >> 32);

        return (hash1, hash2);
    }
}
