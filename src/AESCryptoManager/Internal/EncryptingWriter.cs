using System.Security.Cryptography;

namespace AESCryptoManager.Internal;

/// <summary>
/// Turns plaintext pushed into it into a format v1 stream on <c>destination</c> (see <see cref="StreamFormat"/>).
/// Plaintext collects in a buffer of <see cref="StreamingOptions.BufferSize"/> bytes. A full buffer is sealed only
/// once more data arrives, so the final chunk can carry the last-chunk flag; <see cref="Complete"/> seals the rest.
/// The chunks of a buffer are sealed in parallel when the options allow it; the output is identical either way.
/// Not thread-safe; one writer per stream.
/// </summary>
internal sealed class EncryptingWriter : IDisposable
{
    private readonly Stream _destination;
    private readonly StreamingOptions _options;
    private readonly byte[] _header = new byte[StreamFormat.HeaderSize];
    private readonly byte[] _chunkKey = new byte[AesGcmBackend.KeySize];
    private readonly byte[] _plaintext;
    private readonly byte[] _sealed;
    private int _buffered;
    private long _nextChunkIndex;
    private bool _headerWritten;
    private bool _completed;

    internal EncryptingWriter(EncryptionKey key, Stream destination, RandomFill random, StreamingOptions options)
    {
        _destination = destination;
        _options = options;
        _plaintext = new byte[options.BufferSize];
        _sealed = new byte[options.ChunksPerBuffer * StreamFormat.ChunkCiphertextSize];
        Header.Write(_header, PayloadKind.Stream);
        random(_header.AsSpan(StreamFormat.SaltOffset, StreamFormat.SaltSize));
        random(_header.AsSpan(StreamFormat.NoncePrefixOffset, StreamFormat.NoncePrefixSize));
        StreamFormat.DeriveChunkKey(key.Bytes, _header, _chunkKey);
    }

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
                _destination.Write(SealBuffered(isFinal: false).Span);
            }

            int count = Math.Min(data.Length, _plaintext.Length - _buffered);
            data.Slice(0, count).CopyTo(_plaintext.AsSpan(_buffered));
            _buffered += count;
            data = data.Slice(count);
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
                ReadOnlyMemory<byte> sealedData = await SealBufferedAsync(isFinal: false, cancellationToken).ConfigureAwait(false);
                await _destination.WriteAsync(sealedData, cancellationToken).ConfigureAwait(false);
            }

            int count = Math.Min(data.Length, _plaintext.Length - _buffered);
            data.Span.Slice(0, count).CopyTo(_plaintext.AsSpan(_buffered));
            _buffered += count;
            data = data.Slice(count);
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
        var spare = new byte[StreamFormat.ChunkPlaintextSize];
        try
        {
            while (true)
            {
                _buffered += StreamIO.ReadFully(source, _plaintext, _buffered, _plaintext.Length - _buffered);
                int extra = _buffered < _plaintext.Length ? 0 : StreamIO.ReadFully(source, spare);
                if (extra == 0)
                {
                    return;
                }

                _destination.Write(SealBuffered(isFinal: false).Span);
                spare.AsSpan(0, extra).CopyTo(_plaintext);
                _buffered = extra;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(spare);
        }
    }

    internal async Task CopyFromAsync(Stream source, CancellationToken cancellationToken)
    {
        await WriteAsync(ReadOnlyMemory<byte>.Empty, cancellationToken).ConfigureAwait(false);
        var spare = new byte[StreamFormat.ChunkPlaintextSize];
        try
        {
            while (true)
            {
                _buffered += await StreamIO.ReadFullyAsync(source, _plaintext, _buffered, _plaintext.Length - _buffered, cancellationToken).ConfigureAwait(false);
                int extra = _buffered < _plaintext.Length ? 0 : await StreamIO.ReadFullyAsync(source, spare, cancellationToken).ConfigureAwait(false);
                if (extra == 0)
                {
                    return;
                }

                ReadOnlyMemory<byte> sealedData = await SealBufferedAsync(isFinal: false, cancellationToken).ConfigureAwait(false);
                await _destination.WriteAsync(sealedData, cancellationToken).ConfigureAwait(false);
                spare.AsSpan(0, extra).CopyTo(_plaintext);
                _buffered = extra;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(spare);
        }
    }

    /// <summary>Seals whatever is buffered (possibly nothing), flagging the very last chunk.</summary>
    internal void Complete()
    {
        Write(ReadOnlySpan<byte>.Empty);
        _destination.Write(SealBuffered(isFinal: true).Span);
    }

    internal async Task CompleteAsync(CancellationToken cancellationToken)
    {
        await WriteAsync(ReadOnlyMemory<byte>.Empty, cancellationToken).ConfigureAwait(false);
        ReadOnlyMemory<byte> sealedData = await SealBufferedAsync(isFinal: true, cancellationToken).ConfigureAwait(false);
        await _destination.WriteAsync(sealedData, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_chunkKey);
        CryptographicOperations.ZeroMemory(_plaintext);
    }

    private void ThrowIfCompleted()
    {
        if (_completed)
        {
            throw new InvalidOperationException("The stream has already been completed.");
        }
    }

    // With threads, seal off the caller's thread so an awaiting UI thread never does the work.
    private async Task<ReadOnlyMemory<byte>> SealBufferedAsync(bool isFinal, CancellationToken cancellationToken) =>
        _options.UsesParallelism
            ? await Task.Run(() => SealBuffered(isFinal), cancellationToken).ConfigureAwait(false)
            : SealBuffered(isFinal);

    /// <summary>
    /// Seals the buffered plaintext as consecutive chunks into <c>_sealed</c>. Not final: the buffer is full and
    /// more data follows, so every chunk is a full, non-last chunk. Final: the last chunk (possibly partial or
    /// empty) carries the last-chunk flag.
    /// </summary>
    private ReadOnlyMemory<byte> SealBuffered(bool isFinal)
    {
        ThrowIfCompleted();
        int chunkCount = isFinal
            ? Math.Max(1, (_buffered + StreamFormat.ChunkPlaintextSize - 1) / StreamFormat.ChunkPlaintextSize)
            : _buffered / StreamFormat.ChunkPlaintextSize;

        // Chunk indexes are 32-bit, and only the final chunk may use the very last one.
        if (_nextChunkIndex + chunkCount - (isFinal ? 1 : 0) > uint.MaxValue)
        {
            throw new InvalidOperationException("The data is too large to encrypt as one stream.");
        }

        int total = isFinal
            ? _buffered + (chunkCount * AesGcmBackend.TagSize)
            : chunkCount * StreamFormat.ChunkCiphertextSize;

        if (_options.UsesParallelism && chunkCount > 1)
        {
            Parallel.For(0, chunkCount, new ParallelOptions { MaxDegreeOfParallelism = _options.MaxDegreeOfParallelism }, i => SealChunk(i, chunkCount, isFinal));
        }
        else
        {
            for (int i = 0; i < chunkCount; i++)
            {
                SealChunk(i, chunkCount, isFinal);
            }
        }

        // The plaintext is overwritten by the next buffer and wiped in Dispose; wiping it here too would cost a pass per buffer.
        _buffered = 0;
        _nextChunkIndex += chunkCount;
        _completed = isFinal;
        return _sealed.AsMemory(0, total);
    }

    private void SealChunk(int i, int chunkCount, bool isFinal)
    {
        bool isLastChunk = isFinal && i == chunkCount - 1;
        int start = i * StreamFormat.ChunkPlaintextSize;
        int length = isLastChunk ? _buffered - start : StreamFormat.ChunkPlaintextSize;
        int output = i * StreamFormat.ChunkCiphertextSize;

        Span<byte> nonce = stackalloc byte[AesGcmBackend.NonceSize];
        StreamFormat.BuildNonce(
            _header.AsSpan(StreamFormat.NoncePrefixOffset, StreamFormat.NoncePrefixSize),
            (uint)(_nextChunkIndex + i),
            isLastChunk,
            nonce);

        AesGcmBackend.Encrypt(
            _chunkKey,
            nonce,
            _plaintext.AsSpan(start, length),
            _sealed.AsSpan(output, length),
            _sealed.AsSpan(output + length, AesGcmBackend.TagSize),
            associatedData: default);
    }
}
