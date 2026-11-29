using System;
using System.Buffers;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace XXHash.Managed;

public sealed class XXH3State 
{
    internal ulong[] Accumulator;
    internal ulong[] CustomSecret;
    internal byte[] Buffer;
    internal int BufferedSize;
    internal ulong NumberOfStripesProcessed;
    internal ulong TotalLength;
    internal ulong Seed;

    public XXH3State(ulong seed = 0)
    {
        this.Reset(seed);
    }

    [MemberNotNull(nameof(Accumulator))]
    [MemberNotNull(nameof(CustomSecret))]
    [MemberNotNull(nameof(Buffer))]
    public void Reset(ulong seed = 0)
    {
        this.NumberOfStripesProcessed = 0;
        this.TotalLength = 0;
        this.BufferedSize = 0;
        this.Seed = seed;

        if (this.Buffer != null)
        {
            this.Buffer.AsSpan().Clear();
        }
        else
        {
            this.Buffer = new byte[XXHashShared.XXH3_INTERNALBUFFER_SIZE];
        }

        if (this.Accumulator == null)
        {
            this.Accumulator = new ulong[8];
        }

        XXHashShared.XXH3_INIT_ACC.CopyTo(this.Accumulator);

        if (this.CustomSecret == null)
        {
            this.CustomSecret = new ulong[(int)XXHashShared.XXH_SECRET_DEFAULT_SIZE / sizeof(ulong)];
        }

        XXHash3.XXH3_initCustomSecret(ref Unsafe.As<byte, ulong>(ref MemoryMarshal.GetReference(XXHashShared.XXH3_kSecret)), ref MemoryMarshal.GetReference<ulong>(this.CustomSecret), seed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ulong GetXXH3_64()
    {
        return XXHash3.XXH3_64bits_digest(this);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public XXH128Hash GetXXH3_128()
    {
        return XXHash3.XXH3_128bits_digest(this);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(byte[] data)
    {
        XXHash3.XXH3_update(this, ref MemoryMarshal.GetReference<byte>(data), (uint)data.Length);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(ReadOnlySpan<byte> data)
    {
        XXHash3.XXH3_update(this, ref MemoryMarshal.GetReference<byte>(data), (uint)data.Length);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(ReadOnlyMemory<byte> data)
    {
        XXHash3.XXH3_update(this, ref MemoryMarshal.GetReference<byte>(data.Span), (uint)data.Length);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(ReadOnlySpan<char> data)
    {
        XXHash3.XXH3_update(this, ref Unsafe.As<char, byte>(ref MemoryMarshal.GetReference(data)), ((uint)data.Length) * 2);
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(short data)
    {
        XXHash3.XXH3_update(this, ref Unsafe.As<short, byte>(ref data), sizeof(short));
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(ushort data)
    {
        XXHash3.XXH3_update(this, ref Unsafe.As<ushort, byte>(ref data), sizeof(ushort));
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(int data)
    {
        XXHash3.XXH3_update(this, ref Unsafe.As<int, byte>(ref data), sizeof(int));
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(long data)
    {
        XXHash3.XXH3_update(this, ref Unsafe.As<long, byte>(ref data), sizeof(long));
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(uint data)
    {
        XXHash3.XXH3_update(this, ref Unsafe.As<uint, byte>(ref data), sizeof(uint));
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(ulong data)
    {
        XXHash3.XXH3_update(this, ref Unsafe.As<ulong, byte>(ref data), sizeof(ulong));
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(UInt128 data)
    {
        XXHash3.XXH3_update(this, ref Unsafe.As<UInt128, byte>(ref data), (uint)Unsafe.SizeOf<UInt128>());
    }

    // this is slow method, use of larger chunks is recomended
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(Int128 data)
    {
        XXHash3.XXH3_update(this, ref Unsafe.As<Int128, byte>(ref data), (uint)Unsafe.SizeOf<Int128>());
    }

    // decimal, double, float, datetime, timespan require complex conversion to match their equality rules

    public void Append(ReadOnlySequence<byte> data)
    {
        foreach (var segment in data)
        {
            XXHash3.XXH3_update(this, ref MemoryMarshal.GetReference<byte>(segment.Span), (uint)segment.Length);
        }
    }

    public void Append(Stream stream, int blockSize = 1 << 16)
    {
        var block = ArrayPool<byte>.Shared.Rent(blockSize);

        try
        {
            int readBytes;
            while ((readBytes = stream.Read(block, 0, blockSize)) != 0)
            {
                this.Append(block.AsSpan(..readBytes));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(block);
        }
    }

    public async ValueTask AppendAsync(Stream stream, int blockSize = 1 << 16, CancellationToken cancellationToken = default)
    {
        var block = ArrayPool<byte>.Shared.Rent(blockSize);

        try
        {
            int readBytes;
            while ((readBytes = await stream.ReadAsync(block, cancellationToken)) != 0)
            {
                this.Append(block.AsSpan(..readBytes));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(block);   
        }
    }
}