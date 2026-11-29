namespace UnitTests;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Xunit;
using XXHash.Managed;

public class StreamingTests
{
    [Fact]
    public void StreamingEmptyData()
    {
        var data = Array.Empty<byte>();
        var state = new XXH3State();
        state.Append(data);
        Assert.Equal(XXHash3.XXH3_64(data, 0), state.GetXXH3_64());
        Assert.Equal(XXHash3.XXH3_128(data, 0), state.GetXXH3_128());

        state.Reset(1);
        state.Append(data);
        Assert.Equal(XXHash3.XXH3_64(data, 1), state.GetXXH3_64());
        Assert.Equal(XXHash3.XXH3_128(data, 1), state.GetXXH3_128());
    }

    [Fact]
    public void RandomDataOneBlock()
    {
        var rand = new Random(1343);

        for (int i = 1; i < 1025; ++i)
        {
            var data = new byte[i];
            rand.NextBytes(data); 

            var state = new XXH3State();
            state.Append(data);
            Assert.Equal(XXHash3.XXH3_64(data, 0), state.GetXXH3_64());
            Assert.Equal(XXHash3.XXH3_128(data, 0), state.GetXXH3_128());

            var seed = (ulong)rand.NextInt64();
            state.Reset(seed);
            state.Append(data);
            Assert.Equal(XXHash3.XXH3_64(data, seed), state.GetXXH3_64());
            Assert.Equal(XXHash3.XXH3_128(data, seed), state.GetXXH3_128());
        }
    }

    [Fact]
    public void RandomDataMultipleBlocks()
    {
        var rand = new Random(1343);

        for (int i = 1; i < 16000; ++i)
        {
            var data = new byte[i];
            rand.NextBytes(data);
            var seed = (ulong)rand.NextInt64();

            var totalLength = 0;
            var lastLength = 0;
            var state = new XXH3State(seed);

            while (totalLength < data.Length)
            {
                var nextBlockSize = rand.Next(1024);
                totalLength += nextBlockSize;
                totalLength = Math.Min(totalLength, data.Length);

                state.Append(data[lastLength..totalLength]);
                Assert.Equal(XXHash3.XXH3_64(data.AsSpan(..totalLength), seed), state.GetXXH3_64());
                Assert.Equal(XXHash3.XXH3_128(data.AsSpan(..totalLength), seed), state.GetXXH3_128());
                lastLength = totalLength;
            }
        }
    }

    [Theory]
    [InlineData(1, 1)]
    [InlineData(100, 7)]
    [InlineData(1000, 3)]
    [InlineData(5000, 1)]
    [InlineData(5000, 13)]
    [InlineData(100_000, 1000)]
    public void AppendMultiSegmentSequence(int length, int segmentCount)
    {
        var rand = new Random(length + segmentCount);
        var data = new byte[length];
        rand.NextBytes(data);
        var seed = (ulong)rand.NextInt64();

        var sequence = CreateSequence(data, segmentCount);
        Assert.Equal(length, sequence.Length);

        var state = new XXH3State(seed);
        state.Append(sequence);

        Assert.Equal(XXHash3.XXH3_64(data, seed), state.GetXXH3_64());
        Assert.Equal(XXHash3.XXH3_128(data, seed), state.GetXXH3_128());
    }

    [Fact]
    public void AppendStream()
    {
        var rand = new Random(1345);
        var data = new byte[1_000_003];
        rand.NextBytes(data);
        var seed = (ulong)rand.NextInt64();

        var state = new XXH3State(seed);
        state.Append(new MemoryStream(data), blockSize: 4099);

        Assert.Equal(XXHash3.XXH3_64(data, seed), state.GetXXH3_64());
        Assert.Equal(XXHash3.XXH3_128(data, seed), state.GetXXH3_128());
    }

    // Splits data into segmentCount segments of uneven (but non-empty, where possible) sizes.
    private static ReadOnlySequence<byte> CreateSequence(byte[] data, int segmentCount)
    {
        var rand = new Random(segmentCount);
        var cuts = Enumerable.Range(0, segmentCount - 1).Select(_ => rand.Next(data.Length + 1)).Append(0).Append(data.Length).Distinct().Order().ToArray();

        var first = new Segment(data.AsMemory(cuts[0], cuts[1] - cuts[0]), 0);
        var last = first;

        for (int i = 1; i < cuts.Length - 1; ++i)
        {
            last = last.Append(data.AsMemory(cuts[i], cuts[i + 1] - cuts[i]));
        }

        return new ReadOnlySequence<byte>(first, 0, last, last.Memory.Length);
    }

    private sealed class Segment : ReadOnlySequenceSegment<byte>
    {
        public Segment(ReadOnlyMemory<byte> memory, long runningIndex)
        {
            this.Memory = memory;
            this.RunningIndex = runningIndex;
        }

        public Segment Append(ReadOnlyMemory<byte> memory)
        {
            var next = new Segment(memory, this.RunningIndex + this.Memory.Length);
            this.Next = next;
            return next;
        }
    }

    [Fact]
    public async Task AppendStreamAsync()
    {
        var rand = new Random(1344);
        var data = new byte[123_123_123];
        rand.NextBytes(data);
        var seed = (ulong)rand.NextInt64();
        var stream = new MemoryStream(data);

        var state = new XXH3State(seed);
        await state.AppendAsync(stream);

        Assert.Equal(XXHash3.XXH3_64(data, seed), state.GetXXH3_64());
        Assert.Equal(XXHash3.XXH3_128(data, seed), state.GetXXH3_128());
    }
}
