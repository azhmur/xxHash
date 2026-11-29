using System.Buffers.Binary;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace XXHash.Managed;

[SkipLocalsInit()]
public unsafe static class XXHash3
{
    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    private static ulong XXH3_len_0to16_64b(ref byte input, uint len, ulong seed)
    {
        if (len >= 4) return XXH3_len_4to16_64b(ref input, len, seed);
        if (len != 0) return XXH3_len_1to3_64b(ref input, len, seed);
        return XXHashShared.XXH64_avalanche(seed ^ XXHashShared.GetSecret64(56) ^ XXHashShared.GetSecret64(64));
    }

    // Branchless merge of XXH3_len_4to8_64b and XXH3_len_9to16_64b: both results are computed and
    // one is selected with a mask, avoiding an unpredictable "len > 8" branch for random lengths.
    // All loads are 4 bytes wide at offsets that are in bounds for any len >= 4.
    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    private static ulong XXH3_len_4to16_64b(ref byte input, uint len, ulong seed)
    {
        ulong isLong = (ulong)((8L - len) >> 63); // all ones when len > 8
        ulong is8Plus = (ulong)((7L - len) >> 63); // all ones when len >= 8

        uint a = Unsafe.ReadUnaligned<uint>(ref input);
        uint b = Unsafe.ReadUnaligned<uint>(ref Unsafe.AddByteOffset(ref input, len - 4));
        uint c = Unsafe.ReadUnaligned<uint>(ref Unsafe.AddByteOffset(ref input, (nuint)(4 & is8Plus)));
        uint d = Unsafe.ReadUnaligned<uint>(ref Unsafe.AddByteOffset(ref input, (nuint)((len - 8) & is8Plus)));

        // 9..16 (valid when len >= 8: lo == read64(input), hi == read64(input + len - 8))
        ulong lo = a | ((ulong)c << 32);
        ulong hi = d | ((ulong)b << 32);
        ulong bitflip1 = (XXHashShared.GetSecret64(24) ^ XXHashShared.GetSecret64(32)) + seed;
        ulong bitflip2 = (XXHashShared.GetSecret64(40) ^ XXHashShared.GetSecret64(48)) - seed;
        ulong input_lo = lo ^ bitflip1;
        ulong input_hi = hi ^ bitflip2;
        ulong acc = len
            + BinaryPrimitives.ReverseEndianness(input_lo) + input_hi
            + XXHashShared.XXH3_mul128_fold64(input_lo, input_hi);
        ulong longHash = XXHashShared.XXH3_avalanche(acc);

        // 4..8
        ulong seed2 = seed ^ ((ulong)BinaryPrimitives.ReverseEndianness((uint)seed) << 32);
        ulong bitflip = (XXHashShared.GetSecret64(8) ^ XXHashShared.GetSecret64(16)) - seed2;
        ulong input64 = b + ((ulong)a << 32);
        ulong shortHash = XXHashShared.XXH3_rrmxmx(input64 ^ bitflip, len);

        return shortHash ^ ((shortHash ^ longHash) & isLong);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    private static ulong XXH3_len_1to3_64b(ref byte input, uint len, ulong seed)
    {
        byte c1 = Unsafe.ReadUnaligned<byte>(ref input);
        byte c2 = Unsafe.ReadUnaligned<byte>(ref Unsafe.AddByteOffset(ref input, len >> 1));
        byte c3 = Unsafe.ReadUnaligned<byte>(ref Unsafe.AddByteOffset(ref input, len - 1));

        uint combined = ((uint)c1 << 16) | ((uint)c2 << 24) | ((uint)c3 << 0) | ((uint)len << 8);
        ulong bitflip = (XXHashShared.GetSecret32(0) ^ XXHashShared.GetSecret32(4)) + seed;
        ulong keyed = (ulong)combined ^ bitflip;
        return XXHashShared.XXH64_avalanche(keyed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XXH3_scalarRound(ref ulong acc, ref byte input, ref ulong secret, uint lane)
    {
        ulong data_val = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref input, lane * 8));
        ulong data_key = data_val ^ Unsafe.Add(ref secret, lane);
        Unsafe.Add(ref acc, lane ^ 1) += data_val;
        Unsafe.Add(ref acc, lane) += XXHashShared.XXH_mult32to64(data_key & 0xFFFFFFFF, data_key >> 32);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_accumulate_512_scalar(ref ulong acc, ref byte input, ref ulong secret)
    {
        //for (uint i = 0; i < XXH_ACC_NB; i++)
        //{
        //    XXH3_scalarRound(ref acc, ref input, ref secret, i);
        //}
        XXH3_scalarRound(ref acc, ref input, ref secret, 0);
        XXH3_scalarRound(ref acc, ref input, ref secret, 1);
        XXH3_scalarRound(ref acc, ref input, ref secret, 2);
        XXH3_scalarRound(ref acc, ref input, ref secret, 3);
        XXH3_scalarRound(ref acc, ref input, ref secret, 4);
        XXH3_scalarRound(ref acc, ref input, ref secret, 5);
        XXH3_scalarRound(ref acc, ref input, ref secret, 6);
        XXH3_scalarRound(ref acc, ref input, ref secret, 7);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_accumulate_avx2_PreloadedAcc(ref Vector256<ulong> acc1, ref Vector256<ulong> acc2, ref byte input, ref ulong secret, uint nbStripes)
    {
        for (uint n = 0; n < nbStripes; n++)
        {
            ref byte inp = ref Unsafe.AddByteOffset(ref input, n * XXHashShared.XXH_STRIPE_LEN);
            XXH3_accumulate_512_avx2_preloadedAcc(ref acc1, ref acc2, ref inp, ref Unsafe.AddByteOffset(ref secret, n * XXHashShared.XXH_SECRET_CONSUME_RATE));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_accumulate(ref ulong acc, ref byte input, ref ulong secret, uint nbStripes)
    {
        for (uint n = 0; n < nbStripes; n++)
        {
            ref byte inp = ref Unsafe.AddByteOffset(ref input, n * XXHashShared.XXH_STRIPE_LEN);
            XXH3_accumulate_512(ref acc, ref inp, ref Unsafe.AddByteOffset(ref secret, n * XXHashShared.XXH_SECRET_CONSUME_RATE));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_scalarScrambleRound(ref ulong acc, uint lane, ref ulong secret)
    {
        ulong key64 = Unsafe.Add(ref secret, lane);
        ulong acc64 = Unsafe.Add(ref acc, lane);
        acc64 = XXHashShared.XXH_xorshift64(acc64, 47);
        acc64 ^= key64;
        acc64 *= XXHashShared.XXH_PRIME32_1;
        Unsafe.Add(ref acc, lane) = acc64;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_scrambleAcc_scalar(ref ulong acc, ref ulong secret)
    {
        XXH3_scalarScrambleRound(ref acc, 0, ref secret);
        XXH3_scalarScrambleRound(ref acc, 1, ref secret);
        XXH3_scalarScrambleRound(ref acc, 2, ref secret);
        XXH3_scalarScrambleRound(ref acc, 3, ref secret);
        XXH3_scalarScrambleRound(ref acc, 4, ref secret);
        XXH3_scalarScrambleRound(ref acc, 5, ref secret);
        XXH3_scalarScrambleRound(ref acc, 6, ref secret);
        XXH3_scalarScrambleRound(ref acc, 7, ref secret);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_scrambleAcc(ref ulong acc, ref ulong secret)
    {
        if (Avx2.IsSupported)
        {
            XXH3_scrambleAcc_avx2(ref acc, ref secret);
        }
        else if (Sse2.IsSupported)
        {
            XXH3_scrambleAcc_sse2(ref acc, ref secret);
        }
        else
        {
            XXH3_scrambleAcc_scalar(ref acc, ref secret);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(ReadOnlySpan<byte> data, ulong seed)
    {
        return XXH3_64(ref MemoryMarshal.GetReference(data), (uint)data.Length, seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(ReadOnlySpan<char> data, ulong seed)
    {
        return XXH3_64(ref Unsafe.As<char, byte>(ref MemoryMarshal.GetReference(data)), (uint)(data.Length * 2), seed);
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(short data, ulong seed)
    {
        return XXH3_64(ref Unsafe.As<short, byte>(ref data), sizeof(short), seed);
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(ushort data, ulong seed)
    {
        return XXH3_64(ref Unsafe.As<ushort, byte>(ref data), sizeof(ushort), seed);
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(int data, ulong seed)
    {
        return XXH3_64(ref Unsafe.As<int, byte>(ref data), sizeof(int), seed);
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(uint data, ulong seed)
    {
        return XXH3_64(ref Unsafe.As<uint, byte>(ref data), sizeof(uint), seed);
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(long data, ulong seed)
    {
        return XXH3_64(ref Unsafe.As<long, byte>(ref data), sizeof(long), seed);
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(ulong data, ulong seed)
    {
        return XXH3_64(ref Unsafe.As<ulong, byte>(ref data), sizeof(ulong), seed);
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(UInt128 data, ulong seed)
    {
        return XXH3_64(ref Unsafe.As<UInt128, byte>(ref data), (uint)Unsafe.SizeOf<UInt128>(), seed);
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(Int128 data, ulong seed)
    {
        return XXH3_64(ref Unsafe.As<Int128, byte>(ref data), (uint)Unsafe.SizeOf<Int128>(), seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(int data1, int data2, ulong seed)
    {
        Span<int> data = [data1, data2];
        return XXH3_64(ref Unsafe.As<int, byte>(ref MemoryMarshal.GetReference(data)), 2 * sizeof(int), seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(int data1, int data2, int data3, ulong seed)
    {
        Span<int> data = [data1, data2, data3];
        return XXH3_64(ref Unsafe.As<int, byte>(ref MemoryMarshal.GetReference(data)), 3 * sizeof(int), seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(int data1, int data2, int data3, int data4, ulong seed)
    {
        Span<int> data = [data1, data2, data3, data4];
        return XXH3_64(ref Unsafe.As<int, byte>(ref MemoryMarshal.GetReference(data)), 4 * sizeof(int), seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(int data1, int data2, int data3, int data4, int data5, ulong seed)
    {
        Span<int> data = [data1, data2, data3, data4, data5];
        return XXH3_64(ref Unsafe.As<int, byte>(ref MemoryMarshal.GetReference(data)), 5 * sizeof(int), seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(int data1, int data2, int data3, int data4, int data5, int data6, ulong seed)
    {
        Span<int> data = [data1, data2, data3, data4, data5, data6];
        return XXH3_64(ref Unsafe.As<int, byte>(ref MemoryMarshal.GetReference(data)), 6 * sizeof(int), seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(int data1, int data2, int data3, int data4, int data5, int data6, int data7, ulong seed)
    {
        Span<int> data = [data1, data2, data3, data4, data5, data6, data7];
        return XXH3_64(ref Unsafe.As<int, byte>(ref MemoryMarshal.GetReference(data)), 7 * sizeof(int), seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64(int data1, int data2, int data3, int data4, int data5, int data6, int data7, int data8, ulong seed)
    {
        Span<int> data = [data1, data2, data3, data4, data5, data6, data7, data8];
        return XXH3_64(ref Unsafe.As<int, byte>(ref MemoryMarshal.GetReference(data)), 8 * sizeof(int), seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    private static ulong XXH3_64(ref byte input, uint len, ulong seed64)
    {
        if (len <= 16)
        {
            return XXH3_len_0to16_64b(ref input, len, seed64);
        }
        if (len <= 128)
        {
            return XXH3_len_17to128_64b(ref input, len, seed64);
        }
        if (len <= 240)
        {
            return XXH3_len_129to240_64b(ref input, len, seed64);
        }

        return XXH3_long(ref input, len, seed64);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static ulong XXH3_long(ref byte input, uint len, ulong seed64)
    {
        if (seed64 == 0)
        {
            return XXH3_hashLong_64b_internal(ref input, len, ref Unsafe.As<byte, ulong>(ref MemoryMarshal.GetReference(XXHashShared.XXH3_kSecret)));
        }
        else
        {
            Span<ulong> customSecret = stackalloc ulong[(int)XXHashShared.XXH_SECRET_DEFAULT_SIZE / sizeof(ulong)];
            XXH3_initCustomSecret(ref Unsafe.As<byte, ulong>(ref MemoryMarshal.GetReference(XXHashShared.XXH3_kSecret)), ref MemoryMarshal.GetReference(customSecret), seed64);
            return XXH3_hashLong_64b_internal(ref input, len, ref MemoryMarshal.GetReference(customSecret));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    private static ulong XXH3_len_17to128_64b(ref byte input, uint len, ulong seed)
    {
        ulong acc = len * XXHashShared.XXH_PRIME64_1;
        acc += XXHashShared.XXH3_mix16B(ref input, 0, seed);
        acc += XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, len - 16), 16, seed);

        if (len > 64)
        {
            if (len > 96)
            {
                acc += XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, 48), 96, seed);
                acc += XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, len - 64), 112, seed);
            }
            acc += XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, 32), 64, seed);
            acc += XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, len - 48), 80, seed);
            acc += XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, 16), 32, seed);
            acc += XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, len - 32), 48, seed);
        }
        else
        {
            // 17..64: the "len > 32" pair is computed unconditionally and masked out, because for
            // random lengths that branch is unpredictable. For len <= 32 both reads are clamped
            // to offset 0, which is always in bounds (len >= 17).
            ulong mask = (ulong)((32L - len) >> 63);
            nuint off1 = (nuint)(16 & mask);
            nuint off2 = (nuint)((len - 32) & mask);
            ulong extra = XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, off1), 32, seed)
                        + XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, off2), 48, seed);
            acc += extra & mask;
        }

        return XXHashShared.XXH3_avalanche(acc);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.NoInlining)]
    private static ulong XXH3_len_129to240_64b(
        ref byte input,
        uint len,
        ulong seed)
    {
        ulong acc = len * XXHashShared.XXH_PRIME64_1;
        int nbRounds = (int)len / 16;

        for (uint i = 0; i < 8; i++)
        {
            acc += XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, 16 * i), 16 * i, seed);
        }

        acc = XXHashShared.XXH3_avalanche(acc);

        for (uint i = 8; i < nbRounds; i++)
        {
            acc += XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, 16 * i), (16 * (i - 8)) + XXHashShared.XXH3_MIDSIZE_STARTOFFSET, seed);
        }

        /* last bytes */
        acc += XXHashShared.XXH3_mix16B(ref Unsafe.AddByteOffset(ref input, len - 16), XXHashShared.XXH3_SECRET_SIZE_MIN - XXHashShared.XXH3_MIDSIZE_LASTOFFSET, seed);
        return XXHashShared.XXH3_avalanche(acc);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong XXH3_mix2Accs(ref ulong acc, ref ulong secret)
    {
        return XXHashShared.XXH3_mul128_fold64(
            acc ^ secret,
            Unsafe.Add(ref acc, 1) ^ Unsafe.Add(ref secret, 1));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong XXH3_hashLong_64b_internal(ref byte input, uint len, ref ulong secret)
    {
        Span<ulong> acc = stackalloc ulong[(int)XXHashShared.XXH_ACC_NB];

        XXHashShared.XXH3_INIT_ACC.CopyTo(acc);

        XXH3_hashLong_internal_loop(ref MemoryMarshal.GetReference(acc), ref input, len, ref secret);

        return XXH3_mergeAccs(ref MemoryMarshal.GetReference(acc), ref Unsafe.AddByteOffset(ref secret, XXHashShared.XXH_SECRET_MERGEACCS_START), len * XXHashShared.XXH_PRIME64_1);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_hashLong_internal_loop(ref ulong acc, ref byte input, uint len, ref ulong secret)
    {
        const uint nbStripesPerBlock = (XXHashShared.XXH_SECRET_DEFAULT_SIZE - XXHashShared.XXH_STRIPE_LEN) / XXHashShared.XXH_SECRET_CONSUME_RATE;
        const uint block_len = XXHashShared.XXH_STRIPE_LEN * nbStripesPerBlock;
        uint nb_blocks = (len - 1) / block_len;

        uint nbStripes = ((len - 1) - (block_len * nb_blocks)) / XXHashShared.XXH_STRIPE_LEN;

        /* last stripe */
        ref byte p = ref Unsafe.AddByteOffset(ref input, len - XXHashShared.XXH_STRIPE_LEN);
        ref ulong lastSecret = ref Unsafe.AddByteOffset(ref secret, XXHashShared.XXH_SECRET_DEFAULT_SIZE - XXHashShared.XXH_STRIPE_LEN - XXHashShared.XXH_SECRET_LASTACC_START);

        if (Avx2.IsSupported)
        {
            // Accumulators stay in registers for the whole input, including the tail and the last stripe.
            var acc1 = Vector256.LoadUnsafe(ref acc);
            var acc2 = Vector256.LoadUnsafe(ref acc, 4);

            for (var n = 0; n < nb_blocks; n++)
            {
                XXH3_accumulate_avx2_PreloadedAcc(ref acc1, ref acc2, ref Unsafe.AddByteOffset(ref input, (nuint)n * block_len), ref secret, nbStripesPerBlock);
                XXH3_scrambleAcc_avx2_preloadedAcc(ref acc1, ref acc2, ref Unsafe.AddByteOffset(ref secret, XXHashShared.XXH_SECRET_DEFAULT_SIZE - XXHashShared.XXH_STRIPE_LEN));
            }

            XXH3_accumulate_avx2_PreloadedAcc(ref acc1, ref acc2, ref Unsafe.AddByteOffset(ref input, nb_blocks * block_len), ref secret, nbStripes);
            XXH3_accumulate_512_avx2_preloadedAcc(ref acc1, ref acc2, ref p, ref lastSecret);

            acc1.StoreUnsafe(ref acc);
            acc2.StoreUnsafe(ref acc, 4);
        }
        else
        {
            for (var n = 0; n < nb_blocks; n++)
            {
                XXH3_accumulate(ref acc, ref Unsafe.AddByteOffset(ref input, (nuint)n * block_len), ref secret, nbStripesPerBlock);
                XXH3_scrambleAcc(ref acc, ref Unsafe.AddByteOffset(ref secret, XXHashShared.XXH_SECRET_DEFAULT_SIZE - XXHashShared.XXH_STRIPE_LEN));
            }

            XXH3_accumulate(ref acc, ref Unsafe.AddByteOffset(ref input, nb_blocks * block_len), ref secret, nbStripes);
            XXH3_accumulate_512(ref acc, ref p, ref lastSecret);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong XXH3_mergeAccs(ref ulong acc, ref ulong secret, ulong start)
    {
        for (uint i = 0; i < 4; i++)
        {
            start += XXH3_mix2Accs(ref Unsafe.Add(ref acc, 2 * i), ref Unsafe.AddByteOffset(ref secret, 16 * i));
        }

        return XXHashShared.XXH3_avalanche(start);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void XXH3_initCustomSecret_scalar(ref ulong basicSecret, ref ulong customSecret, ulong seed64)
    {
        const uint nbRounds = XXHashShared.XXH_SECRET_DEFAULT_SIZE / 16;

        for (uint i = 0; i < nbRounds; i++)
        {
            Unsafe.AddByteOffset(ref customSecret, 16 * i) = Unsafe.AddByteOffset(ref basicSecret, 16 * i) + seed64;
            Unsafe.AddByteOffset(ref customSecret, 16 * i + 8) = Unsafe.AddByteOffset(ref basicSecret, 16 * i + 8) - seed64;
        }
    }


    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void XXH3_initCustomSecret(ref ulong basicSecret, ref ulong customSecret, ulong seed64)
    {
        if (Avx2.IsSupported)
        {
            XXH3_initCustomSecret_avx2(ref basicSecret, ref customSecret, seed64);
        }
        else
        {
            XXH3_initCustomSecret_scalar(ref basicSecret, ref customSecret, seed64);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_initCustomSecret_avx2(ref ulong basicSecret, ref ulong customSecret, ulong seed64)
    {
        var seed = Vector256.Create(seed64, 0UL - seed64, seed64, 0UL - seed64);

        for (nuint i = 0; i < XXHashShared.XXH_SECRET_DEFAULT_SIZE / sizeof(ulong); i += (nuint)Vector256<ulong>.Count)
        {
            (Vector256.LoadUnsafe(ref basicSecret, i) + seed).StoreUnsafe(ref customSecret, i);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static unsafe void XXH3_accumulate_512_sse2(ref ulong acc, ref byte input, ref ulong secret)
    {
        const uint blockSize = 16;
        const byte shuffle1 = (((0) << 6) | ((3) << 4) | ((0) << 2) | ((1)));
        const byte shuffle2 = (((1) << 6) | ((0) << 4) | ((3) << 2) | ((2)));

        Round(ref acc, ref input, ref secret, 0);
        Round(ref acc, ref input, ref secret, 1);
        Round(ref acc, ref input, ref secret, 2);
        Round(ref acc, ref input, ref secret, 3);

        [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
        static void Round(ref ulong acc, ref byte input, ref ulong secret, uint i)
        {
            var dataVec = Vector128.LoadUnsafe(ref Unsafe.AddByteOffset(ref input, i * blockSize)).AsUInt64();
            var keyVec = Vector128.LoadUnsafe(ref Unsafe.AddByteOffset(ref secret, i * blockSize));
            var dataKey = Sse2.Xor(dataVec, keyVec).AsUInt32();
            var dataKeyLo = Sse2.Shuffle(dataKey, shuffle1);
            var product = Sse2.Multiply(dataKey, dataKeyLo);
            var data_swap = Sse2.Shuffle(dataVec.AsUInt32(), shuffle2).AsUInt64();
            ref ulong accLine = ref Unsafe.AddByteOffset(ref acc, i * blockSize);
            var xacc = Vector128.LoadUnsafe(ref accLine);
            var sum = Sse2.Add(xacc, data_swap);
            var sum2 = Sse2.Add(product, sum);
            sum2.StoreUnsafe(ref accLine);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static unsafe void XXH3_accumulate_512(ref ulong acc, ref byte input, ref ulong secret)
    {
        if (Avx2.IsSupported)
        {
            XXH3_accumulate_512_avx2(ref acc, ref input, ref secret);
        }
        else if (Sse2.IsSupported)
        {
            XXH3_accumulate_512_sse2(ref acc, ref input, ref secret);
        }
        else
        {
            XXH3_accumulate_512_scalar(ref acc, ref input, ref secret);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_scrambleAcc_sse2(ref ulong acc, ref ulong secret)
    {
        const uint blockSize = 16;
        const byte shuffle1 = (((0) << 6) | ((3) << 4) | ((0) << 2) | ((1)));

        Round(ref acc, ref secret, 0);
        Round(ref acc, ref secret, 1);
        Round(ref acc, ref secret, 2);
        Round(ref acc, ref secret, 3);

        [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
        static void Round(ref ulong acc, ref ulong secret, uint i)
        {
            ref ulong accLine = ref Unsafe.AddByteOffset(ref acc, i * blockSize);
            var accVec = Vector128.LoadUnsafe(ref accLine);
            var shifted = Sse2.ShiftRightLogical(accVec, 47);
            var dataVec = Sse2.Xor(accVec, shifted);
            var keyVec = Vector128.LoadUnsafe(ref Unsafe.AddByteOffset(ref secret, i * blockSize));
            var dataKey = Sse2.Xor(dataVec, keyVec).AsUInt32();
            var dataKeyHi = Sse2.Shuffle(dataKey, shuffle1);
            var prodLo = Sse2.Multiply(dataKey, Vector128.Create((uint)XXHashShared.XXH_PRIME32_1));
            var prodHi = Sse2.Multiply(dataKeyHi, Vector128.Create((uint)XXHashShared.XXH_PRIME32_1));
            Sse2.Add(prodLo.AsUInt64(), Sse2.ShiftLeftLogical(prodHi, 32)).StoreUnsafe(ref accLine);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static unsafe void XXH3_accumulate_512_avx2(ref ulong acc, ref byte input, ref ulong secret)
    {
        const uint blockSize = 32;
        const byte shuffle1 = (((0) << 6) | ((3) << 4) | ((0) << 2) | ((1)));
        const byte shuffle2 = (((1) << 6) | ((0) << 4) | ((3) << 2) | ((2)));

        Round(ref acc, ref input, ref secret, 0);
        Round(ref acc, ref input, ref secret, 1);

        [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
        static void Round(ref ulong acc, ref byte input, ref ulong secret, uint i)
        {
            var dataVec = Vector256.LoadUnsafe(ref Unsafe.AddByteOffset(ref input, i * blockSize)).AsUInt64();
            var keyVec = Vector256.LoadUnsafe(ref Unsafe.AddByteOffset(ref secret, i * blockSize));
            var dataKey = Avx2.Xor(dataVec, keyVec).AsUInt32();
            var dataKeyLo = Avx2.Shuffle(dataKey, shuffle1);
            var product = Avx2.Multiply(dataKey, dataKeyLo);
            var data_swap = Avx2.Shuffle(dataVec.AsUInt32(), shuffle2).AsUInt64();
            ref ulong accLine = ref Unsafe.AddByteOffset(ref acc, i * blockSize);
            var xacc = Vector256.LoadUnsafe(ref accLine);
            var sum = Avx2.Add(xacc, data_swap);
            var sum2 = Avx2.Add(product, sum);
            sum2.StoreUnsafe(ref accLine);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static unsafe void XXH3_accumulate_512_avx2_preloadedAcc(ref Vector256<ulong> acc1, ref Vector256<ulong> acc2, ref byte input, ref ulong secret)
    {
        const uint blockSize = 32;
        const byte shuffle1 = (((0) << 6) | ((3) << 4) | ((0) << 2) | ((1)));
        const byte shuffle2 = (((1) << 6) | ((0) << 4) | ((3) << 2) | ((2)));

        Round(ref acc1, ref input, ref secret, 0);
        Round(ref acc2, ref input, ref secret, 1);

        [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
        static void Round(ref Vector256<ulong> acc, ref byte input, ref ulong secret, uint i)
        {
            var dataVec = Vector256.LoadUnsafe(ref Unsafe.AddByteOffset(ref input, i * blockSize)).AsUInt64();
            var keyVec = Vector256.LoadUnsafe(ref Unsafe.AddByteOffset(ref secret, i * blockSize));
            var dataKey = Avx2.Xor(dataVec, keyVec).AsUInt32();
            var dataKeyLo = Avx2.Shuffle(dataKey, shuffle1);
            var product = Avx2.Multiply(dataKey, dataKeyLo);
            var data_swap = Avx2.Shuffle(dataVec.AsUInt32(), shuffle2).AsUInt64();
            var sum = Avx2.Add(acc, data_swap);
            acc = Avx2.Add(product, sum);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_scrambleAcc_avx2(ref ulong acc, ref ulong secret)
    {
        const uint blockSize = 32;
        const byte shuffle1 = (((0) << 6) | ((3) << 4) | ((0) << 2) | ((1)));

        Round(ref acc, ref secret, 0);
        Round(ref acc, ref secret, 1);

        [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
        static void Round(ref ulong acc, ref ulong secret, uint i)
        {
            ref ulong accLine = ref Unsafe.AddByteOffset(ref acc, i * blockSize);
            var accVec = Vector256.LoadUnsafe(ref accLine);
            var shifted = Avx2.ShiftRightLogical(accVec, 47);
            var dataVec = Avx2.Xor(accVec, shifted);
            var keyVec = Vector256.LoadUnsafe(ref Unsafe.AddByteOffset(ref secret, i * blockSize));
            var dataKey = Avx2.Xor(dataVec, keyVec).AsUInt32();
            var dataKeyHi = Avx2.Shuffle(dataKey, shuffle1);
            var prodLo = Avx2.Multiply(dataKey, Vector256.Create((uint)XXHashShared.XXH_PRIME32_1));
            var prodHi = Avx2.Multiply(dataKeyHi, Vector256.Create((uint)XXHashShared.XXH_PRIME32_1));
            Avx2.Add(prodLo.AsUInt64(), Avx2.ShiftLeftLogical(prodHi, 32)).StoreUnsafe(ref accLine);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void XXH3_scrambleAcc_avx2_preloadedAcc(ref Vector256<ulong> acc1, ref Vector256<ulong> acc2, ref ulong secret)
    {
        const uint blockSize = 32;
        const byte shuffle1 = (((0) << 6) | ((3) << 4) | ((0) << 2) | ((1)));

        Round(ref acc1, ref secret, 0);
        Round(ref acc2, ref secret, 1);

        [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
        static void Round(ref Vector256<ulong> acc, ref ulong secret, uint i)
        {
            var shifted = Avx2.ShiftRightLogical(acc, 47);
            var dataVec = Avx2.Xor(acc, shifted);
            var keyVec = Vector256.LoadUnsafe(ref Unsafe.AddByteOffset(ref secret, i * blockSize));
            var dataKey = Avx2.Xor(dataVec, keyVec).AsUInt32();
            var dataKeyHi = Avx2.Shuffle(dataKey, shuffle1);
            var prodLo = Avx2.Multiply(dataKey, Vector256.Create((uint)XXHashShared.XXH_PRIME32_1));
            var prodHi = Avx2.Multiply(dataKeyHi, Vector256.Create((uint)XXHashShared.XXH_PRIME32_1));
            acc = Avx2.Add(prodLo.AsUInt64(), Avx2.ShiftLeftLogical(prodHi, 32));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static XXH128Hash XXH3_len_0to16_128b(ref byte input, uint len, ulong seed)
    {
        if (len > 8)
            return XXH3_len_9to16_128b(ref input, len, seed);

        if (len >= 4)
            return XXH3_len_4to8_128b(ref input, len, seed);

        if (len > 0)
            return XXH3_len_1to3_128b(ref input, len, seed);

        const ulong bitflipl = 7507096552062056628;
        const ulong bitfliph = 10832796526425111881;
        return new XXH128Hash(XXHashShared.XXH64_avalanche(seed ^ bitflipl), XXHashShared.XXH64_avalanche(seed ^ bitfliph));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static XXH128Hash XXH3_len_1to3_128b(ref byte input, uint len, ulong seed)
    {
        byte c1 = input;
        byte c2 = Unsafe.AddByteOffset(ref input, len >> 1);
        byte c3 = Unsafe.AddByteOffset(ref input, len - 1);

        uint combinedl = ((uint)c1 << 16) | ((uint)c2 << 24) | ((uint)c3 << 0) | ((uint)len << 8);
        uint combinedh = BitOperations.RotateLeft(BinaryPrimitives.ReverseEndianness(combinedl), 13);
        ulong bitflipl = 2267503259 + seed;
        ulong bitfliph = 808198283 - seed;
        ulong keyed_lo = (ulong)combinedl ^ bitflipl;
        ulong keyed_hi = (ulong)combinedh ^ bitfliph;

        return new XXH128Hash(XXHashShared.XXH64_avalanche(keyed_lo), XXHashShared.XXH64_avalanche(keyed_hi));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static XXH128Hash XXH3_len_4to8_128b(ref byte input, uint len, ulong seed)
    {
        seed ^= (ulong)BinaryPrimitives.ReverseEndianness((uint)seed) << 32;
        uint input_lo = Unsafe.ReadUnaligned<uint>(ref input);
        uint input_hi = Unsafe.ReadUnaligned<uint>(ref Unsafe.AddByteOffset(ref input, len - 4));
        ulong input_64 = input_lo + ((ulong)input_hi << 32);
        ulong bitflip = (XXHashShared.GetSecret64(16) ^ XXHashShared.GetSecret64(24)) + seed;
        ulong keyed = input_64 ^ bitflip;

        XXH128Hash m128 = XXHashShared.XXH3_mul128(keyed, XXHashShared.XXH_PRIME64_1 + (len << 2));
        m128.High += (m128.Low << 1);
        m128.Low ^= (m128.High >> 3);

        m128.Low = XXHashShared.XXH_xorshift64(m128.Low, 35);
        m128.Low *= 0x9FB21C651E98DF25UL;
        m128.Low = XXHashShared.XXH_xorshift64(m128.Low, 28);
        m128.High = XXHashShared.XXH3_avalanche(m128.High);

        return m128;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static XXH128Hash XXH3_len_9to16_128b(ref byte input, uint len, ulong seed)
    {
        ulong bitflipl = (XXHashShared.GetSecret64(32) ^ XXHashShared.GetSecret64(40)) - seed;
        ulong bitfliph = (XXHashShared.GetSecret64(48) ^ XXHashShared.GetSecret64(56)) + seed;
        ulong input_lo = Unsafe.ReadUnaligned<ulong>(ref input);
        ulong input_hi = Unsafe.ReadUnaligned<ulong>(ref Unsafe.AddByteOffset(ref input, len - 8));

        XXH128Hash m128 = XXHashShared.XXH3_mul128(input_lo ^ input_hi ^ bitflipl, XXHashShared.XXH_PRIME64_1);
        m128.Low += (ulong)(len - 1) << 54;
        input_hi ^= bitfliph;

        m128.High += input_hi + XXHashShared.XXH_mult32to64((uint)input_hi, XXHashShared.XXH_PRIME32_2 - 1);
        m128.Low ^= BinaryPrimitives.ReverseEndianness(m128.High);

        XXH128Hash h128 = XXHashShared.XXH3_mul128(m128.Low, XXHashShared.XXH_PRIME64_2);
        h128.High += m128.High * XXHashShared.XXH_PRIME64_2;
        h128.Low = XXHashShared.XXH3_avalanche(h128.Low);
        h128.High = XXHashShared.XXH3_avalanche(h128.High);

        return h128;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    public static XXH128Hash XXH3_128(ref byte input, uint len, ulong seed64)
    {
        if (len <= 16)
        {
            return XXH3_len_0to16_128b(ref input, len, seed64);
        }
        if (len <= 128)
        {
            return XXH3_len_17to128_128b(ref input, len, seed64);
        }
        if (len <= 240)
        {
            return XXH3_len_129to240_128b(ref input, len, seed64);
        }

        return XXH3_long128(ref input, len, seed64);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XXH128Hash XXH3_128(ReadOnlySpan<byte> data, ulong seed)
    {
        return XXH3_128(ref MemoryMarshal.GetReference(data), (uint)data.Length, seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XXH128Hash XXH3_128(ReadOnlySpan<char> data, ulong seed)
    {
        return XXH3_128(ref Unsafe.As<char, byte>(ref MemoryMarshal.GetReference(data)), (uint)(data.Length * 2), seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static XXH128Hash XXH3_len_17to128_128b(ref byte input, uint len, ulong seed)
    {
        XXH128Hash acc;
        acc.Low = len * XXHashShared.XXH_PRIME64_1;
        acc.High = 0;

        if (len > 32)
        {
            if (len > 64)
            {
                if (len > 96)
                {
                    XXHashShared.XXH128_mix32B(ref acc, ref Unsafe.AddByteOffset(ref input, 48), ref Unsafe.AddByteOffset(ref input, len - 64), 96, seed);
                }
                XXHashShared.XXH128_mix32B(ref acc, ref Unsafe.AddByteOffset(ref input, 32), ref Unsafe.AddByteOffset(ref input, len - 48), 64, seed);
            }
            XXHashShared.XXH128_mix32B(ref acc, ref Unsafe.AddByteOffset(ref input, 16), ref Unsafe.AddByteOffset(ref input, len - 32), 32, seed);
        }
        XXHashShared.XXH128_mix32B(ref acc, ref input, ref Unsafe.AddByteOffset(ref input, len - 16), 0, seed);

        XXH128Hash h128;
        h128.Low = acc.Low + acc.High;
        h128.High = (acc.Low * XXHashShared.XXH_PRIME64_1)
                    + (acc.High * XXHashShared.XXH_PRIME64_4)
                    + ((len - seed) * XXHashShared.XXH_PRIME64_2);
        h128.Low = XXHashShared.XXH3_avalanche(h128.Low);
        h128.High = 0 - XXHashShared.XXH3_avalanche(h128.High);
        return h128;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static XXH128Hash XXH3_len_129to240_128b(ref byte input, uint len, ulong seed)
    {
        XXH128Hash acc;
        acc.Low = len * XXHashShared.XXH_PRIME64_1;
        acc.High = 0;

        for (uint i = 32; i < 160; i += 32)
        {
            XXHashShared.XXH128_mix32B(ref acc, ref Unsafe.AddByteOffset(ref input, i - 32), ref Unsafe.AddByteOffset(ref input, i - 16), i - 32, seed);
        }

        acc.Low = XXHashShared.XXH3_avalanche(acc.Low);
        acc.High = XXHashShared.XXH3_avalanche(acc.High);

        for (uint i = 160; i <= len; i += 32)
        {
            XXHashShared.XXH128_mix32B(ref acc, ref Unsafe.AddByteOffset(ref input, i - 32), ref Unsafe.AddByteOffset(ref input, i - 16), XXHashShared.XXH3_MIDSIZE_STARTOFFSET + i - 160, seed);
        }

        XXHashShared.XXH128_mix32B(ref acc, ref Unsafe.AddByteOffset(ref input, len - 16), ref Unsafe.AddByteOffset(ref input, len - 32), XXHashShared.XXH3_SECRET_SIZE_MIN - XXHashShared.XXH3_MIDSIZE_LASTOFFSET - 16, 0 - seed);

        XXH128Hash h128;
        h128.Low = acc.Low + acc.High;
        h128.High = (acc.Low * XXHashShared.XXH_PRIME64_1)
                    + (acc.High * XXHashShared.XXH_PRIME64_4)
                    + ((len - seed) * XXHashShared.XXH_PRIME64_2);
        h128.Low = XXHashShared.XXH3_avalanche(h128.Low);
        h128.High = 0 - XXHashShared.XXH3_avalanche(h128.High);
        return h128;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static XXH128Hash XXH3_hashLong_128b_internal(ref byte input, uint len, ref ulong secret)
    {
        Span<ulong> acc = stackalloc ulong[(int)XXHashShared.XXH_ACC_NB];

        XXHashShared.XXH3_INIT_ACC.CopyTo(acc);

        XXH3_hashLong_internal_loop(ref MemoryMarshal.GetReference(acc), ref input, len, ref secret);

        XXH128Hash h128;

        h128.Low = XXH3_mergeAccs(ref MemoryMarshal.GetReference(acc), ref Unsafe.AddByteOffset(ref secret, XXHashShared.XXH_SECRET_MERGEACCS_START), len * XXHashShared.XXH_PRIME64_1);
        h128.High = XXH3_mergeAccs(ref MemoryMarshal.GetReference(acc), ref Unsafe.AddByteOffset(ref secret, XXHashShared.XXH_SECRET_DEFAULT_SIZE - XXHashShared.XXH_ACC_NB * sizeof(ulong) - XXHashShared.XXH_SECRET_MERGEACCS_START), ~(len * XXHashShared.XXH_PRIME64_2));

        return h128;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static XXH128Hash XXH3_long128(ref byte input, uint len, ulong seed64)
    {
        if (seed64 == 0)
        {
            return XXH3_hashLong_128b_internal(ref input, len, ref Unsafe.As<byte, ulong>(ref MemoryMarshal.GetReference(XXHashShared.XXH3_kSecret)));
        }
        else
        {
            Span<ulong> customSecret = stackalloc ulong[(int)XXHashShared.XXH_SECRET_DEFAULT_SIZE / sizeof(ulong)];
            XXH3_initCustomSecret(ref Unsafe.As<byte, ulong>(ref MemoryMarshal.GetReference(XXHashShared.XXH3_kSecret)), ref MemoryMarshal.GetReference(customSecret), seed64);
            return XXH3_hashLong_128b_internal(ref input, len, ref MemoryMarshal.GetReference(customSecret));
        }
    }

    internal static void XXH3_update(XXH3State state, ref byte input, uint len)
    {
        ref var bEnd = ref Unsafe.AddByteOffset(ref input, len);
        const uint nbStripesPerBlock = (XXHashShared.XXH_SECRET_DEFAULT_SIZE - XXHashShared.XXH_STRIPE_LEN) / XXHashShared.XXH_SECRET_CONSUME_RATE;
        const uint XXH3_INTERNALBUFFER_STRIPES = XXHashShared.XXH3_INTERNALBUFFER_SIZE / XXHashShared.XXH_STRIPE_LEN;

        state.TotalLength += len;

        if (state.BufferedSize + len <= XXHashShared.XXH3_INTERNALBUFFER_SIZE) {
            MemoryMarshal.CreateReadOnlySpan(ref input, (int)len).CopyTo(state.Buffer.AsSpan(state.BufferedSize));
            state.BufferedSize += (int)len;
            return;
        }

        if (state.BufferedSize > 0) {
            var loadSize = (int)XXHashShared.XXH3_INTERNALBUFFER_SIZE - state.BufferedSize;
            MemoryMarshal.CreateReadOnlySpan(ref input, loadSize).CopyTo(state.Buffer.AsSpan(state.BufferedSize));
            input = ref Unsafe.AddByteOffset(ref input, loadSize);
            XXH3_consumeStripes(
                ref MemoryMarshal.GetReference<ulong>(state.Accumulator),
                ref state.NumberOfStripesProcessed,
                ref MemoryMarshal.GetReference<byte>(state.Buffer),
                ref MemoryMarshal.GetReference<ulong>(state.CustomSecret),
                XXH3_INTERNALBUFFER_STRIPES);
            state.BufferedSize = 0;
        }

        var remainingSize = Unsafe.ByteOffset(ref input, ref bEnd);
        if (remainingSize > nbStripesPerBlock * XXHashShared.XXH_STRIPE_LEN)
        {
            var nbStripes = (remainingSize - 1) / XXHashShared.XXH_STRIPE_LEN;
            var nbStripesToEnd = (uint)(nbStripesPerBlock - state.NumberOfStripesProcessed);

            XXH3_accumulate(
                ref MemoryMarshal.GetReference<ulong>(state.Accumulator),
                ref input,
                ref Unsafe.AddByteOffset(ref MemoryMarshal.GetReference<ulong>(state.CustomSecret), (nint)(state.NumberOfStripesProcessed * XXHashShared.XXH_SECRET_CONSUME_RATE)),
                nbStripesToEnd);

            XXH3_scrambleAcc(
                ref MemoryMarshal.GetReference<ulong>(state.Accumulator),
                ref Unsafe.AddByteOffset(ref MemoryMarshal.GetReference<ulong>(state.CustomSecret), XXHashShared.SecretLimit));

            state.NumberOfStripesProcessed = 0;
            input = ref Unsafe.AddByteOffset(ref input, nbStripesToEnd * XXHashShared.XXH_STRIPE_LEN);
            nbStripes -= nbStripesToEnd;

            while (nbStripes >= nbStripesPerBlock)
            {
                XXH3_accumulate(
                    ref MemoryMarshal.GetReference<ulong>(state.Accumulator),
                    ref input,
                    ref MemoryMarshal.GetReference<ulong>(state.CustomSecret),
                    nbStripesPerBlock);

                XXH3_scrambleAcc(
                    ref MemoryMarshal.GetReference<ulong>(state.Accumulator),
                    ref Unsafe.AddByteOffset(ref MemoryMarshal.GetReference<ulong>(state.CustomSecret), XXHashShared.XXH_SECRET_DEFAULT_SIZE - XXHashShared.XXH_STRIPE_LEN));

                input = ref Unsafe.AddByteOffset(ref input, nbStripesPerBlock * XXHashShared.XXH_STRIPE_LEN);
                nbStripes -= nbStripesPerBlock;
            }

            XXH3_accumulate(ref MemoryMarshal.GetReference<ulong>(state.Accumulator), ref input, ref MemoryMarshal.GetReference<ulong>(state.CustomSecret), (uint)nbStripes);

            input = ref Unsafe.AddByteOffset(ref input, (nint)(nbStripes * XXHashShared.XXH_STRIPE_LEN));
            state.NumberOfStripesProcessed = (ulong)nbStripes;

            MemoryMarshal.CreateReadOnlySpan(ref Unsafe.AddByteOffset(ref input, -((nint)XXHashShared.XXH_STRIPE_LEN)), (int)XXHashShared.XXH_STRIPE_LEN).CopyTo(state.Buffer.AsSpan(^(int)XXHashShared.XXH_STRIPE_LEN));
        }
        else
        {
            if (remainingSize > XXHashShared.XXH3_INTERNALBUFFER_SIZE)
            {
                ref var limit = ref Unsafe.AddByteOffset(ref bEnd, -(nint)XXHashShared.XXH3_INTERNALBUFFER_SIZE);

                do
                {
                    XXH3_consumeStripes(
                        ref MemoryMarshal.GetReference<ulong>(state.Accumulator),
                        ref state.NumberOfStripesProcessed,
                        ref input,
                        ref MemoryMarshal.GetReference<ulong>(state.CustomSecret),
                        XXH3_INTERNALBUFFER_STRIPES);

                    input = ref Unsafe.AddByteOffset(ref input, XXHashShared.XXH3_INTERNALBUFFER_SIZE);
                }
                while (Unsafe.IsAddressLessThan(ref input, ref limit));

                MemoryMarshal.CreateReadOnlySpan(ref Unsafe.AddByteOffset(ref input, -((nint)XXHashShared.XXH_STRIPE_LEN)), (int)XXHashShared.XXH_STRIPE_LEN).CopyTo(state.Buffer.AsSpan(^(int)XXHashShared.XXH_STRIPE_LEN));
            }
        }

        state.BufferedSize = (int)Unsafe.ByteOffset(ref input, ref bEnd);
        MemoryMarshal.CreateReadOnlySpan(ref input, state.BufferedSize).CopyTo(state.Buffer);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XXH3_consumeStripes(ref ulong acc, ref ulong nbStripesSoFar, ref byte input, ref ulong secret, uint nbStripes)
    {
        const uint nbStripesPerBlock = (XXHashShared.XXH_SECRET_DEFAULT_SIZE - XXHashShared.XXH_STRIPE_LEN) / XXHashShared.XXH_SECRET_CONSUME_RATE;

        if (nbStripesPerBlock - nbStripesSoFar <= nbStripes)
        {
            var nbStripesToEndofBlock = (uint)(nbStripesPerBlock - nbStripesSoFar);
            var nbStripesAfterBlock = nbStripes - nbStripesToEndofBlock;
            XXH3_accumulate(ref acc, ref input, ref Unsafe.AddByteOffset(ref secret, (nint)(nbStripesSoFar * XXHashShared.XXH_SECRET_CONSUME_RATE)), nbStripesToEndofBlock);
            XXH3_scrambleAcc(ref acc, ref Unsafe.AddByteOffset(ref secret, XXHashShared.SecretLimit));
            XXH3_accumulate(ref acc, ref Unsafe.AddByteOffset(ref input, nbStripesToEndofBlock * XXHashShared.XXH_STRIPE_LEN), ref secret, nbStripesAfterBlock);
            nbStripesSoFar = nbStripesAfterBlock;
        }
        else
        {
            XXH3_accumulate(ref acc, ref input, ref Unsafe.AddByteOffset(ref secret, (nuint)nbStripesSoFar * XXHashShared.XXH_SECRET_CONSUME_RATE), nbStripes);
            nbStripesSoFar += nbStripes;
        }
    }

    internal static ulong XXH3_64bits_digest(XXH3State state)
    {
        if (state.TotalLength > XXHashShared.XXH3_MIDSIZE_MAX)
        {
            Span<ulong> acc = stackalloc ulong[(int)XXHashShared.XXH_ACC_NB];
            XXH3_digest_long(ref MemoryMarshal.GetReference(acc), state);
            return XXH3_mergeAccs(
                ref MemoryMarshal.GetReference(acc),
                ref Unsafe.AddByteOffset(ref MemoryMarshal.GetReference<ulong>(state.CustomSecret), XXHashShared.XXH_SECRET_MERGEACCS_START),
                state.TotalLength * XXHashShared.XXH_PRIME64_1);
        }

        return XXH3_64(ref MemoryMarshal.GetReference<byte>(state.Buffer), (uint)state.TotalLength, state.Seed);
    }

    internal static XXH128Hash XXH3_128bits_digest(XXH3State state)
    {
        if (state.TotalLength > XXHashShared.XXH3_MIDSIZE_MAX)
        {
            Span<ulong> acc = stackalloc ulong[(int)XXHashShared.XXH_ACC_NB];
            XXH3_digest_long(ref MemoryMarshal.GetReference(acc), state);
            return new XXH128Hash()
            {
                Low = XXH3_mergeAccs(
                    ref MemoryMarshal.GetReference(acc),
                    ref Unsafe.AddByteOffset(ref MemoryMarshal.GetReference<ulong>(state.CustomSecret), XXHashShared.XXH_SECRET_MERGEACCS_START),
                    state.TotalLength * XXHashShared.XXH_PRIME64_1),
                High = XXH3_mergeAccs(
                    ref MemoryMarshal.GetReference(acc), 
                    ref Unsafe.AddByteOffset(ref MemoryMarshal.GetReference<ulong>(state.CustomSecret), XXHashShared.XXH_SECRET_DEFAULT_SIZE - XXHashShared.XXH_ACC_NB * sizeof(ulong) - XXHashShared.XXH_SECRET_MERGEACCS_START), 
                    ~(state.TotalLength * XXHashShared.XXH_PRIME64_2))
            };
        }

        return XXH3_128(ref MemoryMarshal.GetReference<byte>(state.Buffer), (uint)state.TotalLength, state.Seed);
    }

    private static void XXH3_digest_long(ref ulong acc, XXH3State state)
    {
        Unsafe.CopyBlock(ref Unsafe.As<ulong, byte>(ref acc), ref Unsafe.As<ulong, byte>(ref MemoryMarshal.GetReference<ulong>(state.Accumulator)), XXHashShared.XXH_STRIPE_LEN);
        
        if (state.BufferedSize >= XXHashShared.XXH_STRIPE_LEN)
        {
            var nbStripesSoFar = state.NumberOfStripesProcessed;

            XXH3_consumeStripes(
                ref acc,
                ref nbStripesSoFar,
                ref MemoryMarshal.GetReference<byte>(state.Buffer),
                ref MemoryMarshal.GetReference<ulong>(state.CustomSecret),
                ((uint)state.BufferedSize - 1) / XXHashShared.XXH_STRIPE_LEN);

            XXH3_accumulate_512(
                ref acc,
                ref Unsafe.AddByteOffset(ref MemoryMarshal.GetReference<byte>(state.Buffer), (uint)state.BufferedSize - XXHashShared.XXH_STRIPE_LEN),
                ref Unsafe.AddByteOffset(ref MemoryMarshal.GetReference<ulong>(state.CustomSecret), XXHashShared.SecretLimit - XXHashShared.XXH_SECRET_LASTACC_START));
        }
        else
        {
            Span<byte> lastStripe = stackalloc byte[(int)XXHashShared.XXH_STRIPE_LEN];
            var catchupSize = (int)XXHashShared.XXH_STRIPE_LEN - state.BufferedSize;
            state.Buffer.AsSpan(^catchupSize).CopyTo(lastStripe);
            state.Buffer.AsSpan(0, state.BufferedSize).CopyTo(lastStripe[catchupSize..]);

            XXH3_accumulate_512(
                ref acc,
                ref MemoryMarshal.GetReference(lastStripe),
                ref Unsafe.AddByteOffset(ref MemoryMarshal.GetReference<ulong>(state.CustomSecret), XXHashShared.SecretLimit - XXHashShared.XXH_SECRET_LASTACC_START));
        }
    }
}
