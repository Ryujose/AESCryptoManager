using AESCryptoManager.Internal;

namespace AESCryptoManager;

/// <summary>
/// How streams and files are processed: how much data is held in memory at once, and how many threads
/// encrypt or decrypt its 64 KiB chunks at the same time. The encrypted bytes are identical whatever the
/// options, so data written with one setting reads back with any other (and on Unity).
/// </summary>
/// <remarks>
/// <para>Memory used is about twice <see cref="BufferSize"/>, never the size of the file: a 100 GB file goes
/// through the same buffer as a 1 MB one.</para>
/// <para>Bigger buffers with several threads are faster on fast disks (NVMe) and CPUs with many cores; on slow
/// disks the disk is the limit. <see cref="Default"/> (64 KiB, one thread, no extra threads started) suits
/// low-memory devices and platforms without threads, such as Unity WebGL.</para>
/// </remarks>
public sealed class StreamingOptions
{
    /// <summary>The smallest buffer: one 64 KiB chunk (the unit of the data format).</summary>
    public const int MinimumBufferSize = StreamFormat.ChunkPlaintextSize;

    /// <summary>The largest buffer: 1 GiB.</summary>
    public const int MaximumBufferSize = 1024 * 1024 * 1024;

    /// <summary>Creates options.</summary>
    /// <param name="bufferSize">Bytes of data processed at once, from 64 KiB to 1 GiB; rounded up to whole 64 KiB chunks.</param>
    /// <param name="maxDegreeOfParallelism">How many threads may process chunks at the same time; 1 means none besides the caller's.</param>
    /// <exception cref="ArgumentOutOfRangeException">A value is outside its range.</exception>
    public StreamingOptions(int bufferSize = MinimumBufferSize, int maxDegreeOfParallelism = 1)
    {
        if (bufferSize < MinimumBufferSize || bufferSize > MaximumBufferSize)
        {
            throw new ArgumentOutOfRangeException(nameof(bufferSize), bufferSize, "The buffer must be between 64 KiB and 1 GiB.");
        }

        if (maxDegreeOfParallelism < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxDegreeOfParallelism), maxDegreeOfParallelism, "Use at least one thread.");
        }

        // Round up to whole chunks; 1 GiB is itself a whole number of chunks, so this never exceeds the maximum.
        BufferSize = (int)((bufferSize + (long)MinimumBufferSize - 1) / MinimumBufferSize * MinimumBufferSize);
        MaxDegreeOfParallelism = maxDegreeOfParallelism;
    }

    /// <summary>64 KiB at a time on one thread: the least memory, and no extra threads.</summary>
    public static StreamingOptions Default { get; } = new();

    /// <summary>Bytes of data processed at once: a whole number of 64 KiB chunks.</summary>
    public int BufferSize { get; }

    /// <summary>How many threads may encrypt or decrypt chunks at the same time.</summary>
    public int MaxDegreeOfParallelism { get; }

    internal int ChunksPerBuffer => BufferSize / StreamFormat.ChunkPlaintextSize;

    internal bool UsesParallelism => MaxDegreeOfParallelism > 1 && ChunksPerBuffer > 1;
}
