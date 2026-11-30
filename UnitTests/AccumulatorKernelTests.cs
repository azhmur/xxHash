namespace UnitTests;

using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Xunit.Abstractions;
using XXHash.Managed;

// The hash dispatches to the widest accumulator kernel the CPU supports, so on a given machine the
// end-to-end tests only exercise one of them. This runs every supported kernel directly on the same
// input and checks it against the scalar kernel, so the SSE2 and scalar paths are tested on every
// x64 machine (and the AVX-512 path wherever it's available), and a failure names the broken kernel.
public class AccumulatorKernelTests
{
    private const int StripeLength = 64;
    private const int StripesPerBlock = 16;
    private const int SecretLength = 192;

    // Misaligns the input and last stripe, so the kernels' unaligned loads are covered too.
    private const int InputOffset = 3;

    public AccumulatorKernelTests(ITestOutputHelper output)
    {
        output.WriteLine($"Vector128={XXHash3.Vector128Accumulator.IsSupported} AVX2={XXHash3.Avx2Accumulator.IsSupported} AVX-512={XXHash3.Avx512Accumulator.IsSupported}");
    }

    [Theory]
    [InlineData(0, 0, true)]                                  // last stripe only
    [InlineData(1, 0, false)]                                 // single stripe
    [InlineData(StripesPerBlock - 1, 0, true)]                // just under a block
    [InlineData(StripesPerBlock, 0, false)]                   // exactly one block -> scramble
    [InlineData(1, StripesPerBlock - 1, false)]               // one stripe completes a block
    [InlineData(40, 9, true)]                                 // starts mid-block, crosses two scrambles
    [InlineData(10 * StripesPerBlock + 5, 3, true)]           // many blocks
    public void AllKernelsMatchScalar(int nbStripes, int startStripe, bool withLastStripe)
    {
        var rand = new Random(nbStripes * 1000 + startStripe);
        var input = RandomBytes(rand, InputOffset + nbStripes * StripeLength);
        var lastStripe = withLastStripe ? RandomBytes(rand, InputOffset + StripeLength) : null;
        var secret = RandomULongs(rand, SecretLength / sizeof(ulong));
        var accumulators = RandomULongs(rand, 8);

        var expected = Run<XXHash3.ScalarAccumulator>(accumulators, startStripe, input, nbStripes, secret, lastStripe);

        // The kernels must also give the right block position, not just the right accumulators.
        Assert.Equal((ulong)((startStripe + nbStripes) % StripesPerBlock), expected.StripesSoFar);

        if (XXHash3.Vector128Accumulator.IsSupported)
        {
            AssertSame(expected, Run<XXHash3.Vector128Accumulator>(accumulators, startStripe, input, nbStripes, secret, lastStripe), "Vector128");
        }

        if (XXHash3.Avx2Accumulator.IsSupported)
        {
            AssertSame(expected, Run<XXHash3.Avx2Accumulator>(accumulators, startStripe, input, nbStripes, secret, lastStripe), "AVX2");
        }

        if (XXHash3.Avx512Accumulator.IsSupported)
        {
            AssertSame(expected, Run<XXHash3.Avx512Accumulator>(accumulators, startStripe, input, nbStripes, secret, lastStripe), "AVX-512");
        }
    }

    private static (ulong[] Accumulators, ulong StripesSoFar) Run<TAcc>(ulong[] initialAccumulators, int startStripe, byte[] input, int nbStripes, ulong[] secret, byte[] lastStripe)
        where TAcc : struct, XXHash3.IAccumulator<TAcc>
    {
        var accumulators = (ulong[])initialAccumulators.Clone();
        var stripesSoFar = (ulong)startStripe;

        XXHash3.AccumulateStripes<TAcc>(
            ref accumulators[0],
            ref stripesSoFar,
            // Not input[InputOffset]: with no stripes that index is one past the end (never read).
            ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(input), InputOffset),
            (nuint)nbStripes,
            ref secret[0],
            ref lastStripe is null ? ref Unsafe.NullRef<byte>() : ref lastStripe[InputOffset]);

        return (accumulators, stripesSoFar);
    }

    private static void AssertSame((ulong[] Accumulators, ulong StripesSoFar) expected, (ulong[] Accumulators, ulong StripesSoFar) actual, string kernel)
    {
        Assert.True(expected.Accumulators.AsSpan().SequenceEqual(actual.Accumulators), $"{kernel} accumulators differ from scalar");
        Assert.True(expected.StripesSoFar == actual.StripesSoFar, $"{kernel} stripesSoFar {actual.StripesSoFar} differs from scalar {expected.StripesSoFar}");
    }

    private static byte[] RandomBytes(Random rand, int length)
    {
        var bytes = new byte[length];
        rand.NextBytes(bytes);
        return bytes;
    }

    private static ulong[] RandomULongs(Random rand, int length)
    {
        var values = new ulong[length];
        rand.NextBytes(MemoryMarshal.AsBytes(values.AsSpan()));
        return values;
    }
}
