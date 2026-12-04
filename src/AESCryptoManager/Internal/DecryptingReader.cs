using System.Security.Cryptography;

namespace AESCryptoManager.Internal;

/// <summary>
/// Reads a format v1 stream from <c>source</c> and hands out verified plaintext (see <see cref="StreamFormat"/>).
/// It reads a buffer of chunks at a time, keeping one sealed chunk of look-ahead beyond the buffer, so it always
/// knows which chunk is the last: a stream cut at a chunk boundary fails instead of looking complete. A buffer's
/// plaintext is released only after every chunk in it has verified, then handed out a segment at a time; chunks
/// are opened in parallel when the options allow it. Memory is taken only as data arrives (<see cref="ChunkSlots"/>).
/// A returned piece is valid until the next read. Not thread-safe; one reader per stream.
/// </summary>
internal sealed class DecryptingReader : IDisposable
{
    private const int Chunk = StreamFormat.ChunkPlaintextSize;
    private const int SealedChunk = StreamFormat.ChunkCiphertextSize;

    private readonly EncryptionKey _key;
    private readonly Stream _source;
    private readonly StreamingOptions _options;
    private readonly byte[] _chunkKey = new byte[AesGcmBackend.KeySize];
    private readonly byte[] _noncePrefix = new byte[StreamFormat.NoncePrefixSize];
    private readonly ChunkSlots _sealed;
    private readonly ChunkSlots _plaintext;
    private long _sealedLength;
    private long _nextChunkIndex;
    private bool _started;
    private bool _finished;

    // The verified plaintext of the last buffer opened, not handed out yet.
    private bool _hasPending;
    private long _pendingPosition;
    private long _pendingLength;
    private long _pendingSealedLength;
    private long _consumedBeforePending;

    internal DecryptingReader(EncryptionKey key, Stream source, StreamingOptions options)
    {
        _key = key;
        _source = source;
        _options = options;

        // Room for the buffer plus the look-ahead chunk: when the stream ends right after it, all of them open together.
        _sealed = new ChunkSlots(SealedChunk, options.ChunksPerBuffer + 1, options.ChunksPerSegment);
        _plaintext = new ChunkSlots(Chunk, options.ChunksPerBuffer + 1, options.ChunksPerSegment);
    }

    /// <summary>Bytes of the source (header and chunks) behind the plaintext handed out so far.</summary>
    internal long BytesConsumed { get; private set; }

    /// <summary>The next piece of verified plaintext (possibly empty), or null after the end.</summary>
    internal ReadOnlyMemory<byte>? ReadChunk()
    {
        if (_hasPending || _finished)
        {
            return TakePending();
        }

        if (!_started)
        {
            var header = new byte[StreamFormat.HeaderSize];
            Start(header, StreamIO.ReadFully(_source, header));
        }

        while (_sealedLength < _sealed.Length)
        {
            ArraySegment<byte> space = _sealed.SpaceAt(_sealedLength);
            int read = StreamIO.ReadFully(_source, space.Array!, space.Offset, space.Count);
            _sealedLength += read;
            if (read < space.Count)
            {
                break;
            }
        }

        OpenBuffered();
        return TakePending();
    }

    internal async Task<ReadOnlyMemory<byte>?> ReadChunkAsync(CancellationToken cancellationToken)
    {
        if (_hasPending || _finished)
        {
            return TakePending();
        }

        if (!_started)
        {
            var header = new byte[StreamFormat.HeaderSize];
            Start(header, await StreamIO.ReadFullyAsync(_source, header, cancellationToken).ConfigureAwait(false));
        }

        while (_sealedLength < _sealed.Length)
        {
            ArraySegment<byte> space = _sealed.SpaceAt(_sealedLength);
            int read = await StreamIO.ReadFullyAsync(_source, space.Array!, space.Offset, space.Count, cancellationToken).ConfigureAwait(false);
            _sealedLength += read;
            if (read < space.Count)
            {
                break;
            }
        }

        // With threads, open off the caller's thread so an awaiting UI thread never does the work.
        if (_options.UsesParallelism)
        {
            await Task.Run(OpenBuffered, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            OpenBuffered();
        }

        return TakePending();
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_chunkKey);
        _plaintext.Wipe();
    }

    private void Start(byte[] header, int headerLength)
    {
        if (headerLength != header.Length || !Header.Matches(header, PayloadKind.Stream))
        {
            throw Errors.DecryptionFailed();
        }

        header.AsSpan(StreamFormat.NoncePrefixOffset, StreamFormat.NoncePrefixSize).CopyTo(_noncePrefix);
        StreamFormat.DeriveChunkKey(_key.Bytes, header, _chunkKey);
        BytesConsumed = header.Length;
        _started = true;
    }

    /// <summary>
    /// Opens the buffered chunks. If the stream ended inside the buffer, every chunk in it is opened and the last
    /// one must carry the last-chunk flag. Otherwise the buffer holds one more chunk than it opens: that look-ahead
    /// chunk proves the others aren't last, and it moves to the front for the next read.
    /// </summary>
    private void OpenBuffered()
    {
        // The previous plaintext is overwritten here and wiped in Dispose.
        bool reachedEnd = _sealedLength < _sealed.Length;
        long chunkCount = reachedEnd ? (_sealedLength + SealedChunk - 1) / SealedChunk : _options.ChunksPerBuffer;
        long lastLength = reachedEnd ? _sealedLength - ((chunkCount - 1) * SealedChunk) : SealedChunk;

        // No chunk at all, a final chunk too short to hold a tag, or more chunks than 32-bit indexes allow.
        if (chunkCount == 0 || lastLength < AesGcmBackend.TagSize
            || _nextChunkIndex + chunkCount - (reachedEnd ? 1 : 0) > uint.MaxValue)
        {
            throw Errors.DecryptionFailed();
        }

        _plaintext.Reserve(chunkCount);
        int failures = 0;
        void Open(long i)
        {
            if (!OpenChunk(i, chunkCount, reachedEnd, (int)lastLength))
            {
                Interlocked.Increment(ref failures);
            }
        }

        if (_options.UsesParallelism && chunkCount > 1)
        {
            Parallel.For(0, chunkCount, _options.ParallelOptions, Open);
        }
        else
        {
            for (long i = 0; i < chunkCount && failures == 0; i++)
            {
                Open(i);
            }
        }

        if (failures > 0)
        {
            _plaintext.Wipe();
            throw Errors.DecryptionFailed();
        }

        long openedSealedLength = ((chunkCount - 1) * SealedChunk) + lastLength;
        _nextChunkIndex += chunkCount;
        if (reachedEnd)
        {
            _finished = true;
            _sealedLength = 0;
        }
        else
        {
            // Keep the look-ahead chunk for the next read.
            _sealed.Slot(chunkCount).CopyTo(_sealed.Slot(0));
            _sealedLength -= openedSealedLength;
        }

        _hasPending = true;
        _pendingPosition = 0;
        _pendingLength = openedSealedLength - (chunkCount * AesGcmBackend.TagSize);
        _pendingSealedLength = openedSealedLength;
        _consumedBeforePending = BytesConsumed;
    }

    private bool OpenChunk(long i, long chunkCount, bool reachedEnd, int lastLength)
    {
        bool isLastChunk = reachedEnd && i == chunkCount - 1;
        int sealedLength = i == chunkCount - 1 ? lastLength : SealedChunk;
        int length = sealedLength - AesGcmBackend.TagSize;
        Span<byte> input = _sealed.Slot(i);

        Span<byte> nonce = stackalloc byte[AesGcmBackend.NonceSize];
        StreamFormat.BuildNonce(_noncePrefix, (uint)(_nextChunkIndex + i), isLastChunk, nonce);

        return AesGcmBackend.TryDecrypt(
            _chunkKey,
            nonce,
            input.Slice(0, length),
            input.Slice(length, AesGcmBackend.TagSize),
            _plaintext.Slot(i).Slice(0, length),
            associatedData: default);
    }

    /// <summary>
    /// Hands out the next segment of verified plaintext (an empty one if the buffer held none), or null if nothing is
    /// pending. Pieces end on chunk boundaries, except the last one of the buffer.
    /// </summary>
    private ReadOnlyMemory<byte>? TakePending()
    {
        if (!_hasPending)
        {
            return null;
        }

        ArraySegment<byte> piece = _plaintext.PieceAt(_pendingPosition, _pendingLength - _pendingPosition);
        _pendingPosition += piece.Count;
        _hasPending = _pendingPosition < _pendingLength;
        BytesConsumed = _consumedBeforePending + (_hasPending ? _pendingPosition / Chunk * SealedChunk : _pendingSealedLength);
        return piece;
    }
}
