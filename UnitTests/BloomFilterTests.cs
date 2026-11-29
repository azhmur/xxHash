namespace UnitTests;

using XXHash.Managed;

public class BloomFilterTests
{
    private readonly BloomFilter bloomFilter;

    public BloomFilterTests()
    {
        const int elementCount = 10000;
        const double fpRate = 0.001;

        var (sizeInBytes, millibitsPerKey) = BloomFilter.GenericSizeEstimation(elementCount, fpRate);
        this.bloomFilter = new BloomFilter(millibitsPerKey, sizeInBytes);
    }

    [Fact]
    public void AddedAreMatched()
    {
        this.bloomFilter.AddHash("xxx");
        this.bloomFilter.AddHash("yyy");

        Assert.True(this.bloomFilter.HashMayMatch("xxx"));
        Assert.True(this.bloomFilter.HashMayMatch("yyy"));
    }

    [Fact]
    public void EmptyNonMatched()
    {
        Assert.False(this.bloomFilter.HashMayMatch("xxx"));
        Assert.False(this.bloomFilter.HashMayMatch("yyy"));
    }

    // this depends on bloom filter settings and can produce false positives
    [Fact]
    public void NotAddedNonMatched()
    {
        this.bloomFilter.AddHash("xxx");
        this.bloomFilter.AddHash("yyy");
        
        Assert.False(this.bloomFilter.HashMayMatch("xxx1"));
        Assert.False(this.bloomFilter.HashMayMatch("yyy2"));
    }

    // this depends on bloom filter settings and can produce false positives
    [Fact]
    public void Intersect()
    {
        var otherFilter = new BloomFilter(this.bloomFilter);

        this.bloomFilter.AddHash("xxx");
        otherFilter.AddHash("yyy");
        this.bloomFilter.AddHash("zzz");
        otherFilter.AddHash("zzz");

        bloomFilter.Intersect(otherFilter);

        Assert.True(bloomFilter.PopCount() <= otherFilter.PopCount());

        Assert.False(this.bloomFilter.HashMayMatch("xxx"));
        Assert.False(this.bloomFilter.HashMayMatch("yyy"));
        Assert.True(this.bloomFilter.HashMayMatch("zzz"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(-64)]
    [InlineData(int.MaxValue)]
    public void ConstructorRejectsInvalidSize(int sizeInBytes)
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(() => new BloomFilter(10_000, sizeInBytes));
        Assert.Equal("sizeInBytes", exception.ParamName);
    }

    [Theory]
    [InlineData(1, 64)]
    [InlineData(63, 64)]
    [InlineData(64, 64)]
    [InlineData(65, 128)]
    public void ConstructorRoundsSizeUpToCacheLine(int sizeInBytes, int expectedSize)
    {
        var filter = new BloomFilter(10_000, sizeInBytes);
        Assert.Equal(expectedSize, filter.SizeInBytes);

        filter.AddHash("xxx");
        Assert.True(filter.HashMayMatch("xxx"));
    }

    [Fact]
    public void GenericSizeEstimationReturnsBitsPerKey()
    {
        // Optimal Bloom filter: m = -n * ln(p) / ln(2)^2 bits, i.e. ~9.585 bits per key for p = 1%.
        var (sizeInBytes, millibitsPerKey) = BloomFilter.GenericSizeEstimation(1000, 0.01);

        Assert.Equal(9586, millibitsPerKey);
        Assert.Equal(1199, sizeInBytes);
        Assert.Equal(6, BloomFilter.ChooseNumProbes(millibitsPerKey));
    }

    [Fact]
    public void LoadDataReportsParameterName()
    {
        var wrongSize = new byte[this.bloomFilter.SizeInBytes + 64];

        Assert.Equal("data", Assert.Throws<ArgumentException>(() => this.bloomFilter.LoadData(wrongSize)).ParamName);
        Assert.Equal("data", Assert.Throws<ArgumentException>(() => this.bloomFilter.LoadData(wrongSize.AsSpan())).ParamName);
    }

    [Theory]
    [InlineData(64)]
    [InlineData(128)]
    [InlineData(4096)]
    public void IntersectAndUnionAreBitwise(int sizeInBytes)
    {
        var rand = new Random(sizeInBytes);
        var a = new byte[sizeInBytes];
        var b = new byte[sizeInBytes];
        rand.NextBytes(a);
        rand.NextBytes(b);

        var intersection = new BloomFilter(a.ToArray(), 3);
        intersection.Intersect(new BloomFilter(b.ToArray(), 3));
        Assert.Equal(a.Zip(b, (x, y) => (byte)(x & y)).ToArray(), intersection.Data);

        var union = new BloomFilter(a.ToArray(), 3);
        union.Union(new BloomFilter(b.ToArray(), 3));
        Assert.Equal(a.Zip(b, (x, y) => (byte)(x | y)).ToArray(), union.Data);
    }

    [Fact]
    public void Union()
    {
        var otherFilter = new BloomFilter(this.bloomFilter);

        this.bloomFilter.AddHash("xxx");
        otherFilter.AddHash("yyy");
        this.bloomFilter.AddHash("zzz");
        otherFilter.AddHash("zzz");

        bloomFilter.Union(otherFilter);
        Assert.True(bloomFilter.PopCount() >= otherFilter.PopCount());

        Assert.True(this.bloomFilter.HashMayMatch("xxx"));
        Assert.True(this.bloomFilter.HashMayMatch("yyy"));
        Assert.True(this.bloomFilter.HashMayMatch("zzz"));
    }
}