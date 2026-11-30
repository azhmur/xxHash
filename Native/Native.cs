using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace XXHash.Native;

internal static partial class Native
{
    // Only the x64 binaries include xxh_x86dispatch.c, whose XXH3_*_dispatch exports select
    // AVX-512 / AVX2 / SSE2 at runtime. The Arm64 binaries export just the plain functions, which
    // use NEON unconditionally (it is part of the AArch64 baseline). The JIT folds this check away.
    public static readonly bool HasDispatch = RuntimeInformation.ProcessArchitecture == Architecture.X64;

    // XXH_VECTOR values from xxhash.h.
    private const int XXH_SCALAR = 0;
    private const int XXH_NEON = 4;

    // Returns the vector implementation XXH3 uses: 0 = scalar, 1 = SSE2, 2 = AVX2, 3 = AVX-512, 4 = NEON.
    public static int VectorImplementation()
        => HasDispatch ? Dispatch.XXH_featureTest()
         : RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? XXH_NEON
         : XXH_SCALAR;

    [LibraryImport("xxhash", SetLastError = false)]
    [SuppressGCTransition]
    public static partial ushort XXH_versionNumber();

    // The hash functions run for a time proportional to the input length, so they must not use
    // [SuppressGCTransition]: it would block every GC in the process until the call returns.
    [LibraryImport("xxhash", SetLastError = false)]
    public static partial uint XXH32(ref byte input, nuint length, uint seed);

    [LibraryImport("xxhash", SetLastError = false)]
    public static partial ulong XXH64(ref byte input, nuint length, ulong seed);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64bits(ref byte data, nuint length)
        => HasDispatch ? Dispatch.XXH3_64bits(ref data, length) : Direct.XXH3_64bits(ref data, length);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64bits_withSeed(ref byte data, nuint length, ulong seed)
        => HasDispatch ? Dispatch.XXH3_64bits_withSeed(ref data, length, seed) : Direct.XXH3_64bits_withSeed(ref data, length, seed);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong XXH3_64bits_withSecret(ref byte input, nuint length, ref byte secret, nuint secretSize)
        => HasDispatch ? Dispatch.XXH3_64bits_withSecret(ref input, length, ref secret, secretSize) : Direct.XXH3_64bits_withSecret(ref input, length, ref secret, secretSize);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XXH128_hash_t XXH3_128bits(ref byte input, nuint length)
        => HasDispatch ? Dispatch.XXH3_128bits(ref input, length) : Direct.XXH3_128bits(ref input, length);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XXH128_hash_t XXH3_128bits_withSeed(ref byte input, nuint length, ulong seed)
        => HasDispatch ? Dispatch.XXH3_128bits_withSeed(ref input, length, seed) : Direct.XXH3_128bits_withSeed(ref input, length, seed);

    // x64 only: entry points from xxh_x86dispatch.c.
    private static partial class Dispatch
    {
        // No [SuppressGCTransition]: the runtime binds such imports eagerly, when it compiles the
        // calling method, so VectorImplementation() would fail on Arm64 even though this branch
        // never runs there. Normal imports bind on the first call.
        [LibraryImport("xxhash", SetLastError = false)]
        public static partial int XXH_featureTest();

        [LibraryImport("xxhash", EntryPoint = "XXH3_64bits_dispatch", SetLastError = false)]
        public static partial ulong XXH3_64bits(ref byte data, nuint length);

        [LibraryImport("xxhash", EntryPoint = "XXH3_64bits_withSeed_dispatch", SetLastError = false)]
        public static partial ulong XXH3_64bits_withSeed(ref byte data, nuint length, ulong seed);

        [LibraryImport("xxhash", EntryPoint = "XXH3_64bits_withSecret_dispatch", SetLastError = false)]
        public static partial ulong XXH3_64bits_withSecret(ref byte input, nuint length, ref byte secret, nuint secretSize);

        [LibraryImport("xxhash", EntryPoint = "XXH3_128bits_dispatch", SetLastError = false)]
        public static partial XXH128_hash_t XXH3_128bits(ref byte input, nuint length);

        [LibraryImport("xxhash", EntryPoint = "XXH3_128bits_withSeed_dispatch", SetLastError = false)]
        public static partial XXH128_hash_t XXH3_128bits_withSeed(ref byte input, nuint length, ulong seed);
    }

    // Other architectures: the plain exports.
    private static partial class Direct
    {
        [LibraryImport("xxhash", SetLastError = false)]
        public static partial ulong XXH3_64bits(ref byte data, nuint length);

        [LibraryImport("xxhash", SetLastError = false)]
        public static partial ulong XXH3_64bits_withSeed(ref byte data, nuint length, ulong seed);

        [LibraryImport("xxhash", SetLastError = false)]
        public static partial ulong XXH3_64bits_withSecret(ref byte input, nuint length, ref byte secret, nuint secretSize);

        [LibraryImport("xxhash", SetLastError = false)]
        public static partial XXH128_hash_t XXH3_128bits(ref byte input, nuint length);

        [LibraryImport("xxhash", SetLastError = false)]
        public static partial XXH128_hash_t XXH3_128bits_withSeed(ref byte input, nuint length, ulong seed);
    }
}
