using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace XXHash.Native;

public static class XXHashNative
{
    /// <summary>
    /// Vector implementation the native XXH3 functions use: 0 = scalar, 1 = SSE2, 2 = AVX2, 3 = AVX-512
    /// (selected at runtime on x64), 4 = NEON (Arm64).
    /// </summary>
    public static int VectorImplementation => Native.VectorImplementation();

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXHash3_64(ReadOnlySpan<byte> data)
        => Native.XXH3_64bits(ref MemoryMarshal.GetReference(data), (nuint)data.Length);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXHash3_64(ReadOnlySpan<char> data) => XXHash3_64(MemoryMarshal.AsBytes(data));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXHash3_64(ReadOnlySpan<byte> data, ulong seed)
        => Native.XXH3_64bits_withSeed(ref MemoryMarshal.GetReference(data), (nuint)data.Length, seed);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXHash3_64(ReadOnlySpan<char> data, ulong seed) => XXHash3_64(MemoryMarshal.AsBytes(data), seed);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXHash64(ReadOnlySpan<byte> data, ulong seed)
        => Native.XXH64(ref MemoryMarshal.GetReference(data), (nuint)data.Length, seed);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXHash64(ReadOnlySpan<char> data, ulong seed) => XXHash64(MemoryMarshal.AsBytes(data), seed);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXHash32(ReadOnlySpan<byte> data, uint seed)
        => Native.XXH32(ref MemoryMarshal.GetReference(data), (nuint)data.Length, seed);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXHash32(ReadOnlySpan<char> data, uint seed) => XXHash32(MemoryMarshal.AsBytes(data), seed);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XXH128_hash_t XXHash3_128(ReadOnlySpan<byte> data)
        => Native.XXH3_128bits(ref MemoryMarshal.GetReference(data), (nuint)data.Length);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XXH128_hash_t XXHash3_128(ReadOnlySpan<char> data) => XXHash3_128(MemoryMarshal.AsBytes(data));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XXH128_hash_t XXHash3_128(ReadOnlySpan<byte> data, ulong seed)
        => Native.XXH3_128bits_withSeed(ref MemoryMarshal.GetReference(data), (nuint)data.Length, seed);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XXH128_hash_t XXHash3_128(ReadOnlySpan<char> data, ulong seed) => XXHash3_128(MemoryMarshal.AsBytes(data), seed);
}
