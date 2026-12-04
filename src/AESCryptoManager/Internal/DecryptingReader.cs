using System.Security.Cryptography;

namespace AESCryptoManager.Internal;

/// <summary>
/// Reads a format v1 stream from <c>source</c> and hands out verified plaintext a buffer at a time
/// (see <see cref="StreamFormat"/>). It keeps one sealed chunk of look-ahead beyond the buffer, so it always
/// knows which chunk is the last: a stream cut at a chunk boundary fails instead of looking complete. A buffer's
/// plaintext is released only after every chunk in it has verified; chunks are opened in parallel when the
/// options allow it. A returned buffer is valid until the next read. Not thread-safe; one reader per stream.
/// </summary>
internal sealed class DecryptingReader : IDisposable
{
    private readonly EncryptionKey _key;
    private readonly Stream _source;
    private readonly StreamingOptions _options;
    private readonly byte[] _chunkKey = new byte[AesGcmBackend.KeySize];
    private readonly byte[] _noncePrefix = new byte[StreamFormat.NoncePrefixSize];
    private readonly byte[] _sealed;
    private readonly byte[] _plaintext;
    private int _sealedLength;
    private long _nextChunkIndex;
    private bool _started;
    private bool _finished;

    internal DecryptingReader(EncryptionKey key, Stream source, StreamingOptions options)
    {
        _key = key;
        _source = source;
        _options = options;
        // Room for the buffer plus the look-ahead chunk: when the stream ends right after it, all of them open together.
        _sealed = new byte[(options.ChunksPerBuffer + 1) * StreamFormat.ChunkCiphertextSize];
        _plaintext = new byte[(options.ChunksPerBuffer + 1) * StreamFormat.ChunkPlaintextSize];
    }

    /// <summary>The next verified plaintext, or null after the end.</summary>
    internal ReadOnlyMemory<byte>? ReadChunk()
    {
        if (_finished)
        {
            return null;
        }

        if (!_started)
        {
            var header = new byte[StreamFormat.HeaderSize];
            Start(header, StreamIO.ReadFully(_source, header));
        }

        _sealedLength += StreamIO.ReadFully(_source, _sealed, _sealedLength, _sealed.Length - _sealedLength);
        return OpenBuffered();
    }

    internal async Task<ReadOnlyMemory<byte>?> ReadChunkAsync(CancellationToken cancellationToken)
    {
        if (_finished)
        {
            return null;
        }

        if (!_started)
        {
            var header = new byte[StreamFormat.HeaderSize];
            Start(header, await StreamIO.ReadFullyAsync(_source, header, cancellationToken).ConfigureAwait(false));
        }

        _sealedLength += await StreamIO.ReadFullyAsync(_source, _sealed, _sealedLength, _sealed.Length - _sealedLength, cancellationToken).ConfigureAwait(false);

        // With threads, open off the caller's thread so an awaiting UI thread never does the work.
        return _options.UsesParallelism
            ? await Task.Run(OpenBuffered, cancellationToken).ConfigureAwait(false)
            : OpenBuffered();
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_chunkKey);
        CryptographicOperations.ZeroMemory(_plaintext);
    }

    private void Start(byte[] header, int headerLength)
    {
        if (headerLength != header.Length || !Header.Matches(header, PayloadKind.Stream))
        {
            throw Errors.DecryptionFailed();
        }

        header.AsSpan(StreamFormat.NoncePrefixOffset, StreamFormat.NoncePrefixSize).CopyTo(_noncePrefix);
        StreamFormat.DeriveChunkKey(_key.Bytes, header, _chunkKey);
        _started = true;
    }

    /// <summary>
    /// Opens the buffered chunks. If the stream ended inside the buffer, every chunk in it is opened and the last
    /// one must carry the last-chunk flag. Otherwise the buffer holds one more chunk than it opens: that look-ahead
    /// chunk proves the others aren't last, and it moves to the front for the next read.
    /// </summary>
    private ReadOnlyMemory<byte> OpenBuffered()
    {
        // The previous plaintext is overwritten here and wiped in Dispose.
        bool reachedEnd = _sealedLength < _sealed.Length;
        int chunkCount = reachedEnd
            ? (_sealedLength + StreamFormat.ChunkCiphertextSize - 1) / StreamFormat.ChunkCiphertextSize
            : _options.ChunksPerBuffer;
        int lastLength = reachedEnd ? _sealedLength - ((chunkCount - 1) * StreamFormat.ChunkCiphertextSize) : StreamFormat.ChunkCiphertextSize;

        // No chunk at all, a final chunk too short to hold a tag, or more chunks than 32-bit indexes allow.
        if (chunkCount == 0 || lastLength < AesGcmBackend.TagSize
            || _nextChunkIndex + chunkCount - (reachedEnd ? 1 : 0) > uint.MaxValue)
        {
            throw Errors.DecryptionFailed();
        }

        int failures = 0;
        void Open(int i)
        {
            if (!OpenChunk(i, chunkCount, reachedEnd, lastLength))
            {
                Interlocked.Increment(ref failures);
            }
        }

        if (_options.UsesParallelism && chunkCount > 1)
        {
            Parallel.For(0, chunkCount, new ParallelOptions { MaxDegreeOfParallelism = _options.MaxDegreeOfParallelism }, Open);
        }
        else
        {
            for (int i = 0; i < chunkCount && failures == 0; i++)
            {
                Open(i);
            }
        }

        int plaintextLength = ((chunkCount - 1) * StreamFormat.ChunkPlaintextSize) + lastLength - AesGcmBackend.TagSize;
        if (failures > 0)
        {
            CryptographicOperations.ZeroMemory(_plaintext.AsSpan(0, plaintextLength));
            throw Errors.DecryptionFailed();
        }

        _nextChunkIndex += chunkCount;
        if (reachedEnd)
        {
            _finished = true;
            _sealedLength = 0;
        }
        else
        {
            // Keep the look-ahead chunk for the next read.
            int consumed = chunkCount * StreamFormat.ChunkCiphertextSize;
            Buffer.BlockCopy(_sealed, consumed, _sealed, 0, _sealedLength - consumed);
            _sealedLength -= consumed;
        }

        return _plaintext.AsMemory(0, plaintextLength);
    }

    private bool OpenChunk(int i, int chunkCount, bool reachedEnd, int lastLength)
    {
        bool isLastChunk = reachedEnd && i == chunkCount - 1;
        int sealedLength = i == chunkCount - 1 ? lastLength : StreamFormat.ChunkCiphertextSize;
        int length = sealedLength - AesGcmBackend.TagSize;
        int input = i * StreamFormat.ChunkCiphertextSize;

        Span<byte> nonce = stackalloc byte[AesGcmBackend.NonceSize];
        StreamFormat.BuildNonce(_noncePrefix, (uint)(_nextChunkIndex + i), isLastChunk, nonce);

        return AesGcmBackend.TryDecrypt(
            _chunkKey,
            nonce,
            _sealed.AsSpan(input, length),
            _sealed.AsSpan(input + length, AesGcmBackend.TagSize),
            _plaintext.AsSpan(i * StreamFormat.ChunkPlaintextSize, length),
            associatedData: default);
    }
}
