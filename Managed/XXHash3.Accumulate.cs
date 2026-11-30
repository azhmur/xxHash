using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;

namespace XXHash.Managed;

// The XXH3 long-input core: accumulating 64-byte stripes into the eight 64-bit accumulators and
// scrambling them at the end of every block.
//
// One generic loop (AccumulateStripes) serves one-shot hashing, streaming updates and the streaming
// digest. It loads the accumulators into registers once per call and stores them once at the end.
// Each instruction set only provides the two per-stripe kernels, as an IAccumulator implementation:
//   * Avx512Accumulator  - one 512-bit register (AVX-512F)
//   * Avx2Accumulator    - two 256-bit registers (AVX2)
//   * Vector128Accumulator - four 128-bit registers (NEON on Arm, SSE2 on x86)
//   * ScalarAccumulator  - eight ulongs, for platforms without SIMD
// The JIT specializes AccumulateStripes for each struct, so the kernels inline into the loop and the
// accumulator struct fields live in registers.
public static unsafe partial class XXHash3
{
    private const uint StripesPerBlock = (XXHashShared.XXH_SECRET_DEFAULT_SIZE - XXHashShared.XXH_STRIPE_LEN) / XXHashShared.XXH_SECRET_CONSUME_RATE;

    // Accumulates nbStripes stripes starting at input, continuing the current block at stripe
    // stripesSoFar and scrambling whenever a block is completed. If lastStripe is not a null ref,
    // that stripe is accumulated afterwards with the "last stripe" secret, as the final step of a hash.
    // Updates accumulators and stripesSoFar.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XXH3_accumulateStripes(ref ulong accumulators, ref ulong stripesSoFar, ref byte input, nuint nbStripes, ref ulong secret, ref byte lastStripe)
    {
        if (Avx512Accumulator.IsSupported)
        {
            AccumulateStripes<Avx512Accumulator>(ref accumulators, ref stripesSoFar, ref input, nbStripes, ref secret, ref lastStripe);
        }
        else if (Avx2Accumulator.IsSupported)
        {
            AccumulateStripes<Avx2Accumulator>(ref accumulators, ref stripesSoFar, ref input, nbStripes, ref secret, ref lastStripe);
        }
        else if (Vector128Accumulator.IsSupported)
        {
            AccumulateStripes<Vector128Accumulator>(ref accumulators, ref stripesSoFar, ref input, nbStripes, ref secret, ref lastStripe);
        }
        else
        {
            AccumulateStripes<ScalarAccumulator>(ref accumulators, ref stripesSoFar, ref input, nbStripes, ref secret, ref lastStripe);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void AccumulateStripes<TAcc>(ref ulong accumulators, ref ulong stripesSoFar, ref byte input, nuint nbStripes, ref ulong secret, ref byte lastStripe)
        where TAcc : struct, IAccumulator<TAcc>
    {
        var acc = TAcc.Load(ref accumulators);
        var stripe = (nuint)stripesSoFar;

        while (nbStripes != 0)
        {
            // count >= 1, because stripe < StripesPerBlock. The loop advances the input and secret refs
            // and counts down, which keeps the scalar overhead per stripe to a minimum: on x64 the scalar
            // ALU ops compete with the vector shuffles for execution ports.
            var count = Math.Min(nbStripes, StripesPerBlock - stripe);
            ref ulong key = ref Unsafe.Add(ref secret, stripe);
            nbStripes -= count;
            stripe += count;

            do
            {
                TAcc.Accumulate(ref acc, ref input, ref key);
                input = ref Unsafe.AddByteOffset(ref input, XXHashShared.XXH_STRIPE_LEN);
                key = ref Unsafe.Add(ref key, 1);
            }
            while (--count != 0);

            if (stripe == StripesPerBlock)
            {
                TAcc.Scramble(ref acc, ref Unsafe.AddByteOffset(ref secret, XXHashShared.SecretLimit));
                stripe = 0;
            }
        }

        if (!Unsafe.IsNullRef(ref lastStripe))
        {
            TAcc.Accumulate(ref acc, ref lastStripe, ref Unsafe.AddByteOffset(ref secret, XXHashShared.SecretLimit - XXHashShared.XXH_SECRET_LASTACC_START));
        }

        TAcc.Store(ref acc, ref accumulators);
        stripesSoFar = stripe;
    }

    internal static void XXH3_initCustomSecret(ref ulong basicSecret, ref ulong customSecret, ulong seed64)
    {
        const nuint count = XXHashShared.XXH_SECRET_DEFAULT_SIZE / sizeof(ulong);

        if (Vector256.IsHardwareAccelerated)
        {
            var seed = Vector256.Create(seed64, 0UL - seed64, seed64, 0UL - seed64);

            for (nuint i = 0; i < count; i += (nuint)Vector256<ulong>.Count)
            {
                (Vector256.LoadUnsafe(ref basicSecret, i) + seed).StoreUnsafe(ref customSecret, i);
            }
        }
        else if (Vector128.IsHardwareAccelerated)
        {
            var seed = Vector128.Create(seed64, 0UL - seed64);

            for (nuint i = 0; i < count; i += (nuint)Vector128<ulong>.Count)
            {
                (Vector128.LoadUnsafe(ref basicSecret, i) + seed).StoreUnsafe(ref customSecret, i);
            }
        }
        else
        {
            for (nuint i = 0; i < count; i += 2)
            {
                Unsafe.Add(ref customSecret, i) = Unsafe.Add(ref basicSecret, i) + seed64;
                Unsafe.Add(ref customSecret, i + 1) = Unsafe.Add(ref basicSecret, i + 1) - seed64;
            }
        }
    }

    internal interface IAccumulator<TSelf> where TSelf : struct, IAccumulator<TSelf>
    {
        static abstract TSelf Load(ref ulong source);

        static abstract void Store(ref TSelf acc, ref ulong destination);

        // acc[i ^ 1] += data[i]; acc[i] += lo32(data[i] ^ key[i]) * hi32(data[i] ^ key[i])
        static abstract void Accumulate(ref TSelf acc, ref byte input, ref ulong secret);

        // acc[i] = (acc[i] ^ (acc[i] >> 47) ^ key[i]) * PRIME32_1
        static abstract void Scramble(ref TSelf acc, ref ulong secret);
    }

    // _MM_SHUFFLE(0, 3, 0, 1): moves the high 32 bits of each 64-bit lane down.
    private const byte ShuffleHighToLow = 0b00_11_00_01;

    // _MM_SHUFFLE(1, 0, 3, 2): swaps the two 64-bit lanes of each 128-bit lane.
    private const byte ShuffleSwap64 = 0b01_00_11_10;

    internal struct Avx512Accumulator : IAccumulator<Avx512Accumulator>
    {
        private Vector512<ulong> value;

        // Vector512.IsHardwareAccelerated is false on CPUs where the runtime avoids 512-bit vectors
        // (e.g. because of frequency throttling) or when DOTNET_PreferredVectorBitWidth is lower.
        public static bool IsSupported => Avx512F.IsSupported && Vector512.IsHardwareAccelerated;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static Avx512Accumulator Load(ref ulong source) => new() { value = Vector512.LoadUnsafe(ref source) };

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Store(ref Avx512Accumulator acc, ref ulong destination) => acc.value.StoreUnsafe(ref destination);

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Accumulate(ref Avx512Accumulator acc, ref byte input, ref ulong secret)
        {
            var data = Vector512.LoadUnsafe(ref input).AsUInt64();
            var dataKey = (data ^ Vector512.LoadUnsafe(ref secret)).AsUInt32();
            var product = Avx512F.Multiply(dataKey, Avx512F.Shuffle(dataKey, ShuffleHighToLow));
            var swapped = Avx512F.Shuffle(data.AsUInt32(), ShuffleSwap64).AsUInt64();
            acc.value += swapped + product;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Scramble(ref Avx512Accumulator acc, ref ulong secret)
        {
            var prime = Vector512.Create((uint)XXHashShared.XXH_PRIME32_1);
            var dataKey = acc.value ^ Vector512.ShiftRightLogical(acc.value, 47) ^ Vector512.LoadUnsafe(ref secret);
            var productLow = Avx512F.Multiply(dataKey.AsUInt32(), prime);
            var productHigh = Avx512F.Multiply(Vector512.ShiftRightLogical(dataKey, 32).AsUInt32(), prime);
            acc.value = productLow + Vector512.ShiftLeft(productHigh, 32);
        }
    }

    internal struct Avx2Accumulator : IAccumulator<Avx2Accumulator>
    {
        private Vector256<ulong> low;
        private Vector256<ulong> high;

        public static bool IsSupported => Avx2.IsSupported;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static Avx2Accumulator Load(ref ulong source) => new()
        {
            low = Vector256.LoadUnsafe(ref source),
            high = Vector256.LoadUnsafe(ref source, 4),
        };

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Store(ref Avx2Accumulator acc, ref ulong destination)
        {
            acc.low.StoreUnsafe(ref destination);
            acc.high.StoreUnsafe(ref destination, 4);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Accumulate(ref Avx2Accumulator acc, ref byte input, ref ulong secret)
        {
            acc.low = Round(acc.low, ref input, ref secret);
            acc.high = Round(acc.high, ref Unsafe.AddByteOffset(ref input, 32), ref Unsafe.Add(ref secret, 4));

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            static Vector256<ulong> Round(Vector256<ulong> acc, ref byte input, ref ulong secret)
            {
                var data = Vector256.LoadUnsafe(ref input).AsUInt64();
                var dataKey = (data ^ Vector256.LoadUnsafe(ref secret)).AsUInt32();
                var product = Avx2.Multiply(dataKey, Avx2.Shuffle(dataKey, ShuffleHighToLow));
                var swapped = Avx2.Shuffle(data.AsUInt32(), ShuffleSwap64).AsUInt64();
                return acc + swapped + product;
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Scramble(ref Avx2Accumulator acc, ref ulong secret)
        {
            acc.low = Round(acc.low, ref secret);
            acc.high = Round(acc.high, ref Unsafe.Add(ref secret, 4));

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            static Vector256<ulong> Round(Vector256<ulong> acc, ref ulong secret)
            {
                var prime = Vector256.Create((uint)XXHashShared.XXH_PRIME32_1);
                var dataKey = (acc ^ Vector256.ShiftRightLogical(acc, 47) ^ Vector256.LoadUnsafe(ref secret)).AsUInt32();
                var productLow = Avx2.Multiply(dataKey, prime);
                var productHigh = Avx2.Multiply(Avx2.Shuffle(dataKey, ShuffleHighToLow), prime);
                return productLow + Vector256.ShiftLeft(productHigh, 32);
            }
        }
    }

    internal struct Vector128Accumulator : IAccumulator<Vector128Accumulator>
    {
        private Vector128<ulong> a0;
        private Vector128<ulong> a1;
        private Vector128<ulong> a2;
        private Vector128<ulong> a3;

        public static bool IsSupported => AdvSimd.IsSupported || Sse2.IsSupported;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static Vector128Accumulator Load(ref ulong source) => new()
        {
            a0 = Vector128.LoadUnsafe(ref source),
            a1 = Vector128.LoadUnsafe(ref source, 2),
            a2 = Vector128.LoadUnsafe(ref source, 4),
            a3 = Vector128.LoadUnsafe(ref source, 6),
        };

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Store(ref Vector128Accumulator acc, ref ulong destination)
        {
            acc.a0.StoreUnsafe(ref destination);
            acc.a1.StoreUnsafe(ref destination, 2);
            acc.a2.StoreUnsafe(ref destination, 4);
            acc.a3.StoreUnsafe(ref destination, 6);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Accumulate(ref Vector128Accumulator acc, ref byte input, ref ulong secret)
        {
            acc.a0 = Round(acc.a0, ref input, ref secret);
            acc.a1 = Round(acc.a1, ref Unsafe.AddByteOffset(ref input, 16), ref Unsafe.Add(ref secret, 2));
            acc.a2 = Round(acc.a2, ref Unsafe.AddByteOffset(ref input, 32), ref Unsafe.Add(ref secret, 4));
            acc.a3 = Round(acc.a3, ref Unsafe.AddByteOffset(ref input, 48), ref Unsafe.Add(ref secret, 6));

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            static Vector128<ulong> Round(Vector128<ulong> acc, ref byte input, ref ulong secret)
            {
                var data = Vector128.LoadUnsafe(ref input).AsUInt64();
                var dataKey = data ^ Vector128.LoadUnsafe(ref secret);

                if (AdvSimd.IsSupported)
                {
                    // ext swaps the 64-bit lanes; umlal adds lo32(dataKey) * hi32(dataKey) as 64-bit products.
                    var swapped = AdvSimd.ExtractVector128(data, data, 1);
                    return AdvSimd.MultiplyWideningLowerAndAdd(
                        acc + swapped,
                        AdvSimd.ExtractNarrowingLower(dataKey),
                        AdvSimd.ShiftRightLogicalNarrowingLower(dataKey, 32));
                }
                else
                {
                    var key32 = dataKey.AsUInt32();
                    var product = Sse2.Multiply(key32, Sse2.Shuffle(key32, ShuffleHighToLow));
                    var swapped = Sse2.Shuffle(data.AsUInt32(), ShuffleSwap64).AsUInt64();
                    return acc + swapped + product;
                }
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Scramble(ref Vector128Accumulator acc, ref ulong secret)
        {
            acc.a0 = Round(acc.a0, ref secret);
            acc.a1 = Round(acc.a1, ref Unsafe.Add(ref secret, 2));
            acc.a2 = Round(acc.a2, ref Unsafe.Add(ref secret, 4));
            acc.a3 = Round(acc.a3, ref Unsafe.Add(ref secret, 6));

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            static Vector128<ulong> Round(Vector128<ulong> acc, ref ulong secret)
            {
                var dataKey = acc ^ Vector128.ShiftRightLogical(acc, 47) ^ Vector128.LoadUnsafe(ref secret);

                if (AdvSimd.IsSupported)
                {
                    // dataKey * PRIME32_1 == (hi32 * PRIME32_1 << 32) + lo32 * PRIME32_1 (mod 2^64)
                    var prime = Vector64.Create((uint)XXHashShared.XXH_PRIME32_1);
                    var productHigh = AdvSimd.MultiplyWideningLower(AdvSimd.ShiftRightLogicalNarrowingLower(dataKey, 32), prime);
                    return AdvSimd.MultiplyWideningLowerAndAdd(Vector128.ShiftLeft(productHigh, 32), AdvSimd.ExtractNarrowingLower(dataKey), prime);
                }
                else
                {
                    var prime = Vector128.Create((uint)XXHashShared.XXH_PRIME32_1);
                    var key32 = dataKey.AsUInt32();
                    var productLow = Sse2.Multiply(key32, prime);
                    var productHigh = Sse2.Multiply(Sse2.Shuffle(key32, ShuffleHighToLow), prime);
                    return productLow + Vector128.ShiftLeft(productHigh, 32);
                }
            }
        }
    }

    [InlineArray(8)]
    internal struct ScalarAccumulator : IAccumulator<ScalarAccumulator>
    {
        private ulong element0;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static ScalarAccumulator Load(ref ulong source) => Unsafe.ReadUnaligned<ScalarAccumulator>(ref Unsafe.As<ulong, byte>(ref source));

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Store(ref ScalarAccumulator acc, ref ulong destination) => Unsafe.WriteUnaligned(ref Unsafe.As<ulong, byte>(ref destination), acc);

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Accumulate(ref ScalarAccumulator acc, ref byte input, ref ulong secret)
        {
            ref ulong a = ref Unsafe.As<ScalarAccumulator, ulong>(ref acc);

            for (nuint lane = 0; lane < XXHashShared.XXH_ACC_NB; lane++)
            {
                ulong data = Unsafe.ReadUnaligned<ulong>(ref Unsafe.AddByteOffset(ref input, lane * sizeof(ulong)));
                ulong dataKey = data ^ Unsafe.ReadUnaligned<ulong>(ref Unsafe.As<ulong, byte>(ref Unsafe.Add(ref secret, lane)));
                Unsafe.Add(ref a, lane ^ 1) += data;
                Unsafe.Add(ref a, lane) += XXHashShared.XXH_mult32to64(dataKey & 0xFFFFFFFF, dataKey >> 32);
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Scramble(ref ScalarAccumulator acc, ref ulong secret)
        {
            ref ulong a = ref Unsafe.As<ScalarAccumulator, ulong>(ref acc);

            for (nuint lane = 0; lane < XXHashShared.XXH_ACC_NB; lane++)
            {
                ulong value = Unsafe.Add(ref a, lane);
                value ^= value >> 47;
                value ^= Unsafe.ReadUnaligned<ulong>(ref Unsafe.As<ulong, byte>(ref Unsafe.Add(ref secret, lane)));
                Unsafe.Add(ref a, lane) = value * XXHashShared.XXH_PRIME32_1;
            }
        }
    }
}
