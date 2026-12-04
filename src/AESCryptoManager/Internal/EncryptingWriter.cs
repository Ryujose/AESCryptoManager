using System.Security.Cryptography;

namespace AESCryptoManager.Internal;

/// <summary>
/// Turns plaintext pushed into it into a format v1 stream on <c>destination</c> (see <see cref="StreamFormat"/>).
/// Plaintext collects in a buffer of <see cref="StreamingOptions.BufferSize"/> bytes, whose memory is taken only
/// as data arrives (<see cref="ChunkSlots"/>). A full buffer is sealed only once more data arrives, so the final
/// chunk can carry the last-chunk flag; <see cref="Complete"/> seals the rest. The chunks of a buffer are sealed in
/// parallel when the options allow it; the output is identical either way. Not thread-safe; one writer per stream.
/// </summary>
internal sealed class EncryptingWriter : IDisposable
{
    private const int Chunk = StreamFormat.ChunkPlaintextSize;
    private const int SealedChunk = StreamFormat.ChunkCiphertextSize;

    private readonly Stream _destination;
    private readonly StreamingOptions _options;
    private readonly ProgressThrottle? _progress;
    private readonly byte[] _header = new byte[StreamFormat.HeaderSize];
    private readonly byte[] _chunkKey = new byte[AesGcmBackend.KeySize];
    private readonly ChunkSlots _plaintext;
    private readonly ChunkSlots _sealed;
    private long _buffered;
    private long _nextChunkIndex;
    private bool _headerWritten;
    private bool _completed;

    // progress receives the plaintext bytes encrypted and written so far; null for none.
    internal EncryptingWriter(EncryptionKey key, Stream destination, RandomFill random, StreamingOptions options, ProgressThrottle? progress = null)
    {
        _destination = destination;
        _options = options;
        _progress = progress;
        _plaintext = new ChunkSlots(Chunk, options.ChunksPerBuffer, options.ChunksPerSegment);
        _sealed = new ChunkSlots(SealedChunk, options.ChunksPerBuffer, options.ChunksPerSegment);
        Header.Write(_header, PayloadKind.Stream);
        random(_header.AsSpan(StreamFormat.SaltOffset, StreamFormat.SaltSize));
        random(_header.AsSpan(StreamFormat.NoncePrefixOffset, StreamFormat.NoncePrefixSize));
        StreamFormat.DeriveChunkKey(key.Bytes, _header, _chunkKey);
    }

    /// <summary>Plaintext bytes encrypted and written to the destination so far.</summary>
    internal long PlaintextWritten { get; private set; }

    internal void Write(ReadOnlySpan<byte> data)
    {
        ThrowIfCompleted();
        if (!_headerWritten)
        {
            _destination.Write(_header, 0, _header.Length);
            _headerWritten = true;
        }

        while (!data.IsEmpty)
        {
            if (_buffered == _plaintext.Length)
            {
                WriteSealed(SealBuffered(isFinal: false));
            }

            data = data.Slice(Append(data));
        }
    }

    internal async Task WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        ThrowIfCompleted();
        if (!_headerWritten)
        {
            await _destination.WriteAsync(_header, cancellationToken).ConfigureAwait(false);
            _headerWritten = true;
        }

        while (!data.IsEmpty)
        {
            if (_buffered == _plaintext.Length)
            {
                await WriteSealedAsync(await SealBufferedAsync(isFinal: false, cancellationToken).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);
            }

            data = data.Slice(Append(data.Span));
        }
    }

    /// <summary>
    /// Reads <paramref name="source"/> to its end straight into the buffer (no intermediate copy). When the buffer is
    /// full, a 64 KiB spare read tells whether more data follows before the full buffer is sealed as not-last.
    /// Call <see cref="Complete"/> afterwards.
    /// </summary>
    internal void CopyFrom(Stream source)
    {
        Write(ReadOnlySpan<byte>.Empty);
        byte[]? spare = null;
        try
        {
            while (true)
            {
                if (!Fill(source))
                {
                    return;
                }

                spare ??= new byte[Chunk];
                int extra = StreamIO.ReadFully(source, spare);
                if (extra == 0)
                {
                    return;
                }

                WriteSealed(SealBuffered(isFinal: false));
                Append(spare.AsSpan(0, extra));
            }
        }
        finally
        {
            if (spare is not null)
            {
                CryptographicOperations.ZeroMemory(spare);
            }
        }
    }

    internal async Task CopyFromAsync(Stream source, CancellationToken cancellationToken)
    {
        await WriteAsync(ReadOnlyMemory<byte>.Empty, cancellationToken).ConfigureAwait(false);
        byte[]? spare = null;
        try
        {
            while (true)
            {
                if (!await FillAsync(source, cancellationToken).ConfigureAwait(false))
                {
                    return;
                }

                spare ??= new byte[Chunk];
                int extra = await StreamIO.ReadFullyAsync(source, spare, cancellationToken).ConfigureAwait(false);
                if (extra == 0)
                {
                    return;
                }

                await WriteSealedAsync(await SealBufferedAsync(isFinal: false, cancellationToken).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);
                Append(spare.AsSpan(0, extra));
            }
        }
        finally
        {
            if (spare is not null)
            {
                CryptographicOperations.ZeroMemory(spare);
            }
        }
    }

    /// <summary>Seals whatever is buffered (possibly nothing), flagging the very last chunk.</summary>
    internal void Complete()
    {
        Write(ReadOnlySpan<byte>.Empty);
        WriteSealed(SealBuffered(isFinal: true));
    }

    internal async Task CompleteAsync(CancellationToken cancellationToken)
    {
        await WriteAsync(ReadOnlyMemory<byte>.Empty, cancellationToken).ConfigureAwait(false);
        await WriteSealedAsync(await SealBufferedAsync(isFinal: true, cancellationToken).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_chunkKey);
        _plaintext.Wipe();
    }

    private void ThrowIfCompleted()
    {
        if (_completed)
        {
            throw new InvalidOperationException("The stream has already been completed.");
        }
    }

    /// <summary>Copies as much of <paramref name="data"/> as fits in the current segment of the buffer; returns the count.</summary>
    private int Append(ReadOnlySpan<byte> data)
    {
        ArraySegment<byte> space = _plaintext.SpaceAt(_buffered);
        int count = Math.Min(data.Length, space.Count);
        data.Slice(0, count).CopyTo(space.AsSpan(0, count));
        _buffered += count;
        return count;
    }

    /// <summary>Reads into the buffer until it is full (true) or the source ends (false).</summary>
    private bool Fill(Stream source)
    {
        while (_buffered < _plaintext.Length)
        {
            ArraySegment<byte> space = _plaintext.SpaceAt(_buffered);
            int read = StreamIO.ReadFully(source, space.Array!, space.Offset, space.Count);
            _buffered += read;
            if (read < space.Count)
            {
                return false;
            }
        }

        return true;
    }

    private async Task<bool> FillAsync(Stream source, CancellationToken cancellationToken)
    {
        while (_buffered < _plaintext.Length)
        {
            ArraySegment<byte> space = _plaintext.SpaceAt(_buffered);
            int read = await StreamIO.ReadFullyAsync(source, space.Array!, space.Offset, space.Count, cancellationToken).ConfigureAwait(false);
            _buffered += read;
            if (read < space.Count)
            {
                return false;
            }
        }

        return true;
    }

    // With threads, seal off the caller's thread so an awaiting UI thread never does the work.
    private async Task<Sealed> SealBufferedAsync(bool isFinal, CancellationToken cancellationToken) =>
        _options.UsesParallelism
            ? await Task.Run(() => SealBuffered(isFinal), cancellationToken).ConfigureAwait(false)
            : SealBuffered(isFinal);

    /// <summary>
    /// Seals the buffered plaintext as consecutive chunks into the sealed buffer, which then holds the ciphertext as
    /// one run of bytes. Not final: the buffer is full and more data follows, so every chunk is a full, non-last
    /// chunk. Final: the last chunk (possibly partial or empty) carries the last-chunk flag.
    /// </summary>
    private Sealed SealBuffered(bool isFinal)
    {
        ThrowIfCompleted();
        long chunkCount = isFinal ? Math.Max(1, (_buffered + Chunk - 1) / Chunk) : _buffered / Chunk;

        // Chunk indexes are 32-bit, and only the final chunk may use the very last one.
        if (_nextChunkIndex + chunkCount - (isFinal ? 1 : 0) > uint.MaxValue)
        {
            throw new InvalidOperationException("The data is too large to encrypt as one stream.");
        }

        var result = new Sealed(
            isFinal ? _buffered + (chunkCount * AesGcmBackend.TagSize) : chunkCount * SealedChunk,
            _buffered);

        // Allocate before sealing in parallel (an empty final chunk has no plaintext segment yet).
        _plaintext.Reserve(chunkCount);
        _sealed.Reserve(chunkCount);
        if (_options.UsesParallelism && chunkCount > 1)
        {
            Parallel.For(0, chunkCount, _options.ParallelOptions, i => SealChunk(i, chunkCount, isFinal));
        }
        else
        {
            for (long i = 0; i < chunkCount; i++)
            {
                SealChunk(i, chunkCount, isFinal);
            }
        }

        // The plaintext is overwritten by the next buffer and wiped in Dispose; wiping it here too would cost a pass per buffer.
        _buffered = 0;
        _nextChunkIndex += chunkCount;
        _completed = isFinal;
        return result;
    }

    private void SealChunk(long i, long chunkCount, bool isFinal)
    {
        bool isLastChunk = isFinal && i == chunkCount - 1;
        int length = isLastChunk ? (int)(_buffered - (i * Chunk)) : Chunk;
        Span<byte> output = _sealed.Slot(i);

        Span<byte> nonce = stackalloc byte[AesGcmBackend.NonceSize];
        StreamFormat.BuildNonce(
            _header.AsSpan(StreamFormat.NoncePrefixOffset, StreamFormat.NoncePrefixSize),
            (uint)(_nextChunkIndex + i),
            isLastChunk,
            nonce);

        AesGcmBackend.Encrypt(
            _chunkKey,
            nonce,
            _plaintext.Slot(i).Slice(0, length),
            output.Slice(0, length),
            output.Slice(length, AesGcmBackend.TagSize),
            associatedData: default);
    }

    /// <summary>Writes the sealed buffer a segment at a time, reporting the plaintext each piece covers.</summary>
    private void WriteSealed(Sealed result)
    {
        long position = 0;
        long writtenBefore = PlaintextWritten;
        while (position < result.Length)
        {
            ArraySegment<byte> piece = _sealed.PieceAt(position, result.Length - position);
            _destination.Write(piece.Array!, piece.Offset, piece.Count);
            position += piece.Count;
            Advance(writtenBefore, position, result);
        }
    }

    private async Task WriteSealedAsync(Sealed result, CancellationToken cancellationToken)
    {
        long position = 0;
        long writtenBefore = PlaintextWritten;
        while (position < result.Length)
        {
            ArraySegment<byte> piece = _sealed.PieceAt(position, result.Length - position);
            await _destination.WriteAsync(piece.AsMemory(), cancellationToken).ConfigureAwait(false);
            position += piece.Count;
            Advance(writtenBefore, position, result);
        }
    }

    // Pieces end on chunk boundaries, except the last one, which completes the buffer.
    private void Advance(long writtenBefore, long sealedPosition, Sealed result)
    {
        PlaintextWritten = writtenBefore + (sealedPosition == result.Length ? result.Plaintext : sealedPosition / SealedChunk * Chunk);
        _progress?.Update(PlaintextWritten);
    }

    /// <summary>A sealed buffer: its length in bytes, and the plaintext bytes it holds.</summary>
    private readonly struct Sealed(long length, long plaintext)
    {
        public long Length { get; } = length;

        public long Plaintext { get; } = plaintext;
    }
}
