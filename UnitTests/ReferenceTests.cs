namespace UnitTests;

using System;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;
using Xunit.Abstractions;
using XXHash.Managed;
using Reference = System.IO.Hashing;

// Compares against System.IO.Hashing, an independent managed implementation, so these tests run on
// every platform (including Arm, where the native library isn't shipped). Run them with
// DOTNET_EnableAVX2=0 or DOTNET_EnableHWIntrinsic=0 to cover the other vector paths on x64.
public class ReferenceTests
{
    private const int BlockSize = 1024;

    public ReferenceTests(ITestOutputHelper output)
    {
        output.WriteLine($"AVX-512F={Avx512F.IsSupported} Vector512={Vector512.IsHardwareAccelerated} AVX2={Avx2.IsSupported} SSE2={Sse2.IsSupported} AdvSimd={AdvSimd.IsSupported}");
    }

    public static TheoryData<int> LongLengths => new()
    {
        BlockSize - 1, BlockSize, BlockSize + 1, 2 * BlockSize, 2 * BlockSize + 1, 4095, 4096, 4097, 65_536, 100_003, (1 << 20) + 7,
    };

    [Fact]
    public void AllLengthsUpToTwoBlocks()
    {
        var rand = new Random(2001);
        var data = new byte[2 * BlockSize + 64];
        rand.NextBytes(data);

        for (int length = 0; length <= data.Length; ++length)
        {
            var input = data.AsSpan(0, length);
            var seed = (ulong)rand.NextInt64();
            AssertOneShot(input, 0);
            AssertOneShot(input, seed);
        }
    }

    [Theory]
    [MemberData(nameof(LongLengths))]
    public void LongInputs(int length)
    {
        var rand = new Random(length);
        var data = new byte[length];
        rand.NextBytes(data);

        AssertOneShot(data, 0);
        AssertOneShot(data, (ulong)rand.NextInt64());
    }

    // Chunk sizes around stripe (64), internal buffer (256) and block (1024) boundaries; 0 = random sizes.
    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(63)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(255)]
    [InlineData(256)]
    [InlineData(257)]
    [InlineData(1023)]
    [InlineData(1024)]
    [InlineData(1025)]
    [InlineData(4096)]
    [InlineData(0)]
    public void StreamingMatchesReference(int chunkSize)
    {
        var rand = new Random(chunkSize + 7);

        foreach (var length in new[] { 0, 1, 240, 241, 1024, 1025, 2049, 10_000, 100_003 })
        {
            var data = new byte[length];
            rand.NextBytes(data);
            var seed = (ulong)rand.NextInt64();

            var state = new XXH3State(seed);
            for (int offset = 0; offset < length;)
            {
                var size = Math.Min(chunkSize == 0 ? rand.Next(1, 3000) : chunkSize, length - offset);
                state.Append(data.AsSpan(offset, size));
                offset += size;
            }

            Assert.Equal(Reference.XxHash3.HashToUInt64(data, (long)seed), state.GetXXH3_64());
            Assert.Equal(Reference.XxHash128.HashToUInt128(data, (long)seed), state.GetXXH3_128().ToUInt128());
        }
    }

    // A digest must not change the state: appending after a digest continues the same stream.
    [Fact]
    public void DigestDoesNotChangeState()
    {
        var rand = new Random(77);
        var data = new byte[50_000];
        rand.NextBytes(data);

        var state = new XXH3State(5);
        for (int offset = 0; offset < data.Length; offset += 3_333)
        {
            var size = Math.Min(3_333, data.Length - offset);
            state.Append(data.AsSpan(offset, size));
            Assert.Equal(Reference.XxHash3.HashToUInt64(data.AsSpan(0, offset + size), 5), state.GetXXH3_64());
        }
    }

    private static void AssertOneShot(ReadOnlySpan<byte> input, ulong seed)
    {
        Assert.Equal(Reference.XxHash3.HashToUInt64(input, (long)seed), XXHash3.XXH3_64(input, seed));
        Assert.Equal(Reference.XxHash128.HashToUInt128(input, (long)seed), XXHash3.XXH3_128(input, seed).ToUInt128());
        Assert.Equal(Reference.XxHash64.HashToUInt64(input, (long)seed), XXHash64.XXH64(input, seed));
    }
}
