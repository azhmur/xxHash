namespace UnitTests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using XXHash.Managed;
using XXHash.Native;

public class ManagedvsNative
{
    [Fact]
    public void NativeDispatchMatchesCpu()
    {
        int expected =
            System.Runtime.Intrinsics.Arm.AdvSimd.IsSupported ? 4 :
            System.Runtime.Intrinsics.X86.Avx512F.IsSupported ? 3 :
            System.Runtime.Intrinsics.X86.Avx2.IsSupported ? 2 :
            System.Runtime.Intrinsics.X86.Sse2.IsSupported ? 1 : 0;

        Assert.Equal(expected, XXHashNative.VectorImplementation);
    }

    [Fact]
    public void RandomDataOneBlock()
    {
        var rand = new Random(1343);

        for (int i = 0; i < 1025; ++i)
        {
            var data = new byte[i];
            rand.NextBytes(data);

            Assert.Equal(XXHash3.XXH3_64(data, 0), XXHashNative.XXHash3_64(data, 0));
            Assert.Equal(XXHash3.XXH3_128(data, 0).ToUInt128(), XXHashNative.XXHash3_128(data, 0).ToUInt128());

            var seed = (ulong)rand.NextInt64();
            Assert.Equal(XXHash3.XXH3_64(data, seed), XXHashNative.XXHash3_64(data, seed));
            Assert.Equal(XXHash3.XXH3_128(data, seed).ToUInt128(), XXHashNative.XXHash3_128(data, seed).ToUInt128());
        }
    }

    // Covers all native entry points (including the char overloads) and managed XXH64, up to inputs longer than RandomDataOneBlock.
    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(32)]
    [InlineData(1000)]
    [InlineData(4095)]
    [InlineData(4096)]
    [InlineData(4097)]
    [InlineData(100_003)]
    public void AllEntryPointsMatchNative(int length)
    {
        var rand = new Random(length);
        var data = new byte[length];
        rand.NextBytes(data);
        var seed = (ulong)rand.NextInt64();

        Assert.Equal(XXHash3.XXH3_64(data, 0), XXHashNative.XXHash3_64(data));
        Assert.Equal(XXHash3.XXH3_64(data, seed), XXHashNative.XXHash3_64(data, seed));
        Assert.Equal(XXHash3.XXH3_128(data, 0).ToUInt128(), XXHashNative.XXHash3_128(data).ToUInt128());
        Assert.Equal(XXHash3.XXH3_128(data, seed).ToUInt128(), XXHashNative.XXHash3_128(data, seed).ToUInt128());
        Assert.Equal(XXHash64.XXH64(data, seed), XXHashNative.XXHash64(data, seed));

        var chars = new string((char)('a' + length % 26), length / 2);
        Assert.Equal(XXHash3.XXH3_64(chars, seed), XXHashNative.XXHash3_64(chars, seed));
        Assert.Equal(XXHash64.XXH64(chars, seed), XXHashNative.XXHash64(chars, seed));
        Assert.Equal(XXHashNative.XXHash32(System.Runtime.InteropServices.MemoryMarshal.AsBytes(chars.AsSpan()), (uint)seed), XXHashNative.XXHash32(chars, (uint)seed));
    }
}
