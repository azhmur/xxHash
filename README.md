# xxHash for .NET

Fast, non-cryptographic hashing for .NET: a fully managed, hardware-accelerated implementation of
[xxHash](https://github.com/Cyan4973/xxHash) (XXH3-64, XXH3-128, XXH64), a cache-friendly Bloom filter,
and a package with the official native xxHash library for six platforms.

| Package | What it is |
|---|---|
| [XXHash.Managed](https://www.nuget.org/packages/XXHash.Managed/) | Pure C# XXH3-64, XXH3-128 and XXH64, with streaming and a Bloom filter. Vectorized with AVX-512, AVX2, SSE2 or Arm NEON, with a scalar fallback. |
| [XXHash.Native](https://www.nuget.org/packages/XXHash.Native/) | P/Invoke bindings for the reference C library (xxHash 0.8.4), shipped for win-x64, win-arm64, linux-x64, linux-arm64, osx-x64 and osx-arm64. |

Both packages target .NET 10.

```
dotnet add package XXHash.Managed
```

## Should you use this or System.IO.Hashing?

[System.IO.Hashing](https://www.nuget.org/packages/System.IO.Hashing/) is Microsoft's implementation of
the same algorithms. It is well maintained, produces the same hashes, and is a good default.
XXHash.Managed is worth it when:

- **You hash large inputs.** It is 10–16% faster for XXH3-64 from 32 KiB up, and up to 26% faster for
  XXH3-128 (see [Benchmarks](#benchmarks)).
- **You stream.** Incremental hashing runs as fast as hashing in one call, about 25% faster than
  System.IO.Hashing's streaming API.
- **You want the extras:** overloads for primitive values, `ReadOnlySequence<byte>` and `Stream` input,
  and the Bloom filter.

For very short strings (under about 16 characters), System.IO.Hashing is currently faster.

## Usage

### One-shot hashing

```csharp
using XXHash.Managed;

byte[] data = File.ReadAllBytes("input.bin");

ulong h64 = XXHash3.XXH3_64(data, seed: 0);
XXH128Hash h128 = XXHash3.XXH3_128(data, seed: 0);
ulong legacy = XXHash64.XXH64(data, seed: 0);

UInt128 asUInt128 = h128;              // implicit conversion
Console.WriteLine(h128);               // 32 hex digits, high half first
var (low, high) = h128;                // or deconstruct
```

Every method takes a `seed`; the same input and seed always give the same hash, on every platform and
CPU.

**Strings** hash their UTF-16 code units, the same as hashing `MemoryMarshal.AsBytes(text.AsSpan())`.
To match a hash computed elsewhere on UTF-8 text, hash the UTF-8 bytes instead:

```csharp
ulong utf16Hash = XXHash3.XXH3_64("hello", seed: 0);
ulong utf8Hash = XXHash3.XXH3_64(Encoding.UTF8.GetBytes("hello"), seed: 0);
```

**Primitive values** have their own overloads, so they need no buffer:

```csharp
ulong a = XXHash3.XXH3_64(42L, seed: 0);
ulong b = XXHash3.XXH3_64(1, 2, 3, seed: 0);   // up to eight ints
```

### Streaming

Use `XXH3State` when the input doesn't fit in one buffer: it's larger than the maximum array size
(~2 GiB), it arrives in pieces, or it's a `Stream` or `ReadOnlySequence<byte>`.

```csharp
var state = new XXH3State(seed: 10);

await using var file = File.OpenRead("large.bin");
await state.AppendAsync(file);

ulong h64 = state.GetXXH3_64();
XXH128Hash h128 = state.GetXXH3_128();
```

- **Mixed input:** `Append` accepts `byte[]`, spans, `ReadOnlyMemory<byte>`, `ReadOnlySequence<byte>`, a
  `Stream`, strings and primitive values.
- **Digests don't consume the state:** `GetXXH3_64` and `GetXXH3_128` leave it unchanged, so you can
  keep appending and take another digest later.
- **Reuse:** `Reset(seed)` starts a new hash without allocating.
- **Not a `HashCode` replacement:** an `XXH3State` holds a buffer of several hundred bytes. Use it for
  data streams, not for combining a few fields.

### Bloom filter

A blocked Bloom filter, adapted from RocksDB's FastLocalBloom (Apache 2.0, see [License](#license)). Each key touches a single 64-byte cache
line, so lookups cost about one cache miss. Probing is vectorized.

```csharp
using XXHash.Managed;

// Size for 1,000,000 keys at a 1% false-positive rate.
var (sizeInBytes, millibitsPerKey) = BloomFilter.GenericSizeEstimation(1_000_000, fpRate: 0.01);
var filter = new BloomFilter(millibitsPerKey, sizeInBytes);

filter.AddHash("apple");

filter.HashMayMatch("apple");   // true
filter.HashMayMatch("pear");    // false, or true about 1% of the time

// Persist and restore: keep the probe count and seed alongside the bytes.
byte[] bytes = filter.SaveData();
var restored = new BloomFilter(bytes, filter.NumberOfProbes, filter.Seed);
```

- **Combining filters:** `Union` and `Intersect` combine filters of the same size, probe count and seed.
- **Comparing filters:** `PopCount` counts the set bits. `ToFingerprint64` and `ToFingerprint128`
  hash the filter's contents.
- **Sizing:** you choose the size up front, so you need a rough idea of the key count. About 10 bits
  (1.25 bytes) per key gives roughly 1% false positives. `EstimatedFpRate` predicts the rate for a given
  size.

### Native library

XXHash.Native calls the reference C implementation. It is useful as a cross-check, or when you want
exactly the upstream code:

```csharp
using XXHash.Native;

ulong h64 = XXHashNative.XXHash3_64(data, seed: 0);
XXH128_hash_t h128 = XXHashNative.XXHash3_128(data, seed: 0);
ulong h = XXHashNative.XXHash64(data, seed: 0);

int simd = XXHashNative.VectorImplementation;  // 1 = SSE2, 2 = AVX2, 3 = AVX-512, 4 = NEON
```

On x64 the library picks AVX-512, AVX2 or SSE2 at runtime; on Arm64 it uses NEON. For small inputs the
managed implementation is faster, because a native call costs more than the hash itself.

## Hardware acceleration

XXHash.Managed picks the widest code path the CPU supports. The JIT removes the others:

| CPU | Code path |
|---|---|
| x64 with AVX-512F (when .NET enables 512-bit vectors) | AVX-512 |
| x64 with AVX2 | AVX2 |
| Other x64 | SSE2 |
| Arm64 | NEON |
| Anything else | Scalar |

All paths produce identical results. The tests compare every path against the scalar one, against
System.IO.Hashing, and against the native library.

## Benchmarks

Measured with BenchmarkDotNet on an Intel Core i7-12700K (AVX2), .NET 11, Windows 11. Lower is better.

**XXH3-64 on byte arrays:**

| Implementation | 1 KiB | 32 KiB | 1 MiB |
|---|---:|---:|---:|
| **XXHash.Managed** | **23.8 ns** | **483 ns** | **15.9 µs** (~66 GB/s) |
| XXHash.Native (C) | 31.1 ns | 490 ns | 16.1 µs |
| System.IO.Hashing | 27.5 ns | 559 ns | 17.5 µs |
| Standart.Hash.xxHash | 47.9 ns | 1,078 ns | 34.6 µs |
| XXHash3.NET | 189.8 ns | 5,536 ns | 177.1 µs |
| XXH64, for comparison | 55.6 ns | 1,662 ns | 54.0 µs |

**Other workloads:**

| Workload | XXHash.Managed | System.IO.Hashing | XXHash.Native |
|---|---:|---:|---:|
| XXH3-128, 1 MiB | 15.7 µs | 21.2 µs | 15.4 µs |
| Streaming, 512 KB | 8.7 µs | 10.9 µs | – |
| Mixed small inputs, XXH3-64 | 5.6 ns | 6.8 ns | 7.6 ns |
| 7-char string, XXH3-64 | 3.4 ns | 1.8 ns | – |

**Bloom filter lookups:** about 6.2 ns, the same as a `HashSet<T>` and about 12 times faster than
BloomFilter.NetCore (72–75 ns).

To run them yourself:

```
dotnet run -c Release --project Benchmarks -- --filter '*'
```

`--filter` also accepts a single class, such as `'*StreamingTests*'`.

## Building and testing

```
git clone --recurse-submodules https://github.com/azhmur/xxHash.git
dotnet test UnitTests -c Release
```

| Path | Contents |
|---|---|
| `Managed/` | XXHash.Managed. The vectorized XXH3 core is in `XXHash3.Accumulate.cs`. |
| `Native/` | XXHash.Native bindings. Prebuilt libraries are in `Native/runtimes/<rid>/native/`. |
| `UnitTests/` | Tests against System.IO.Hashing, the native library, and each SIMD path directly. |
| `Benchmarks/` | BenchmarkDotNet suite. |
| `external/xxHash` | Upstream xxHash, as a git submodule. |

**Native binaries** are built by the
[native-binaries workflow](https://github.com/azhmur/xxHash/blob/master/.github/workflows/native-binaries.yml). It builds each platform on its own
runner, checks that a rebuild is byte-identical, runs the tests on every platform, and opens a PR with
the results. Updating the `external/xxHash` submodule on master triggers it.

**Releases:** bump `<Version>` in `Managed/Managed.csproj` or `Native/Native.csproj`, merge to master, then
push the release tag of that package: `managed-v<version>` (e.g. `managed-v1.7.2`) or `native-v<version>`
(e.g. `native-v8.4.0.3`). The [NuGet workflow](https://github.com/azhmur/xxHash/blob/master/.github/workflows/nuget.yml)
checks that the tag matches the package's `<Version>` and publishes it through nuget.org trusted publishing, with a
GitHub build provenance attestation (`gh attestation verify <package>.nupkg --repo azhmur/xxHash`). Pushes to master
only build, test and pack.

## Other implementations

- [Cyan4973/xxHash](https://github.com/Cyan4973/xxHash): the reference C implementation by Yann Collet
- [System.IO.Hashing](https://github.com/dotnet/runtime/tree/main/src/libraries/System.IO.Hashing/src/System/IO/Hashing): Microsoft's .NET implementation
- [K4os.Hash.xxHash](https://github.com/MiloszKrajewski/K4os.Hash.xxHash) by Milosz Krajewski
- [Standart.Hash.xxHash](https://github.com/uranium62/xxHash) by Alexander Melnik

## License

[BSD 2-Clause](https://github.com/azhmur/xxHash/blob/master/LICENSE.txt), the same license as the upstream [xxHash library](https://github.com/Cyan4973/xxHash).

The Bloom filter (`BloomFilter.cs`) is derived from [RocksDB](https://github.com/facebook/rocksdb) and is
used under the Apache License 2.0, so the XXHash.Managed package is licensed `BSD-2-Clause AND Apache-2.0`.
See [THIRD-PARTY-NOTICES.txt](https://github.com/azhmur/xxHash/blob/master/THIRD-PARTY-NOTICES.txt).
