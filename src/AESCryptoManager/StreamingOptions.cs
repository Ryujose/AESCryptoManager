using AESCryptoManager.Internal;

namespace AESCryptoManager;

/// <summary>
/// How streams and files are processed: how much data is held in memory at once, and how many threads
/// encrypt or decrypt its 64 KiB chunks at the same time. The encrypted bytes are identical whatever the
/// options, so data written with one setting reads back with any other (and on Unity).
/// </summary>
/// <remarks>
/// <para>Memory is taken only as data arrives: about twice <see cref="BufferSize"/> at most, and never more than
/// about twice the data itself. A 100 GB file goes through a 16 MiB buffer as easily as a 1 MB one, and a buffer
/// bigger than the file holds the whole file at once.</para>
/// <para>Bigger buffers with several threads are faster on fast disks (NVMe) and CPUs with many cores, up to a
/// point (a few MiB per thread); beyond it they only use more memory. <see cref="Default"/> (64 KiB, one thread,
/// no extra threads started) suits low-memory devices and platforms without threads, such as Unity WebGL.</para>
/// </remarks>
public sealed class StreamingOptions
{
    /// <summary>The smallest buffer: one 64 KiB chunk (the unit of the data format). Smaller sizes are rounded up to it.</summary>
    public const int MinimumBufferSize = StreamFormat.ChunkPlaintextSize;

    /// <summary>
    /// The largest buffer: 256 TiB, the most one stream can hold (2^32 chunks of 64 KiB), so a buffer this big always
    /// holds the whole stream.
    /// </summary>
    public const long MaximumBufferSize = (long)StreamFormat.ChunkPlaintextSize << 32;

    // Buffers are stored in segments of this many chunks (4 MiB), allocated as data arrives. Measured on 24 cores with
    // a 16 MiB buffer: 4 MiB segments run as fast as one big array (about 8 GB/s), 1 MiB segments about 30% slower.
    internal const int DefaultChunksPerSegment = 64;

    /// <summary>Creates options.</summary>
    /// <param name="bufferSize">
    /// Bytes of data processed at once, rounded up to whole 64 KiB chunks: any size from 1 byte (one chunk) to
    /// <see cref="MaximumBufferSize"/>.
    /// </param>
    /// <param name="maxDegreeOfParallelism">How many threads may process chunks at the same time; 1 means none besides the caller's.</param>
    /// <exception cref="ArgumentOutOfRangeException">A value is outside its range.</exception>
    public StreamingOptions(long bufferSize = MinimumBufferSize, int maxDegreeOfParallelism = 1)
        : this(bufferSize, maxDegreeOfParallelism, DefaultChunksPerSegment)
    {
    }

    // Tests use small segments to cross segment boundaries with little data.
    internal StreamingOptions(long bufferSize, int maxDegreeOfParallelism, int chunksPerSegment)
    {
        if (bufferSize < 1 || bufferSize > MaximumBufferSize)
        {
            throw new ArgumentOutOfRangeException(nameof(bufferSize), bufferSize, "The buffer must be at least 1 byte and at most 256 TiB, the most one stream can hold.");
        }

        if (maxDegreeOfParallelism < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxDegreeOfParallelism), maxDegreeOfParallelism, "Use at least one thread.");
        }

        // Round up to whole chunks; the maximum is itself a whole number of chunks, so this never exceeds it.
        BufferSize = (((bufferSize - 1) / MinimumBufferSize) + 1) * MinimumBufferSize;
        MaxDegreeOfParallelism = maxDegreeOfParallelism;
        ChunksPerSegment = chunksPerSegment;
    }

    /// <summary>64 KiB at a time on one thread: the least memory, and no extra threads.</summary>
    public static StreamingOptions Default { get; } = new();

    /// <summary>Bytes of data processed at once: a whole number of 64 KiB chunks.</summary>
    public long BufferSize { get; }

    /// <summary>How many threads may encrypt or decrypt chunks at the same time.</summary>
    public int MaxDegreeOfParallelism { get; }

    internal long ChunksPerBuffer => BufferSize / StreamFormat.ChunkPlaintextSize;

    internal int ChunksPerSegment { get; }

    internal bool UsesParallelism => MaxDegreeOfParallelism > 1 && ChunksPerBuffer > 1;

    internal ParallelOptions ParallelOptions => new() { MaxDegreeOfParallelism = MaxDegreeOfParallelism };
}
