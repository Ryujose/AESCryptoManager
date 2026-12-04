using System.Security.Cryptography;

namespace AESCryptoManager.Internal;

/// <summary>
/// Reads a format v1 stream from <c>source</c> and hands out verified plaintext one chunk at a time
/// (see <see cref="StreamFormat"/>). It reads one chunk ahead to know which chunk is the last, so
/// a stream cut at a chunk boundary fails instead of looking complete. A returned chunk is valid
/// until the next read. Not thread-safe; one reader per stream.
/// </summary>
internal sealed class DecryptingReader : IDisposable
{
    private readonly EncryptionKey _key;
    private readonly Stream _source;
    private readonly byte[] _chunkKey = new byte[AesGcmBackend.KeySize];
    private readonly byte[] _noncePrefix = new byte[StreamFormat.NoncePrefixSize];
    private readonly byte[] _plaintext = new byte[StreamFormat.ChunkPlaintextSize];
    private byte[] _current = new byte[StreamFormat.ChunkCiphertextSize];
    private byte[] _next = new byte[StreamFormat.ChunkCiphertextSize];
    private int _currentLength;
    private int _nextLength;
    private int _plaintextLength;
    private uint _chunkIndex;
    private bool _started;
    private bool _finished;

    internal DecryptingReader(EncryptionKey key, Stream source)
    {
        _key = key;
        _source = source;
    }

    /// <summary>The next verified chunk of plaintext, or null after the last one.</summary>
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
            _currentLength = StreamIO.ReadFully(_source, _current);
        }

        bool isLastChunk = _currentLength < _current.Length;
        if (!isLastChunk)
        {
            _nextLength = StreamIO.ReadFully(_source, _next);
            isLastChunk = _nextLength == 0;
        }

        return OpenCurrentChunk(isLastChunk);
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
            _currentLength = await StreamIO.ReadFullyAsync(_source, _current, cancellationToken).ConfigureAwait(false);
        }

        bool isLastChunk = _currentLength < _current.Length;
        if (!isLastChunk)
        {
            _nextLength = await StreamIO.ReadFullyAsync(_source, _next, cancellationToken).ConfigureAwait(false);
            isLastChunk = _nextLength == 0;
        }

        return OpenCurrentChunk(isLastChunk);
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

    private ReadOnlyMemory<byte> OpenCurrentChunk(bool isLastChunk)
    {
        CryptographicOperations.ZeroMemory(_plaintext.AsSpan(0, _plaintextLength));
        _plaintextLength = 0;

        if (_currentLength < AesGcmBackend.TagSize || (!isLastChunk && _chunkIndex == uint.MaxValue))
        {
            throw Errors.DecryptionFailed();
        }

        int length = _currentLength - AesGcmBackend.TagSize;
        Span<byte> nonce = stackalloc byte[AesGcmBackend.NonceSize];
        StreamFormat.BuildNonce(_noncePrefix, _chunkIndex, isLastChunk, nonce);

        bool verified = AesGcmBackend.TryDecrypt(
            _chunkKey,
            nonce,
            _current.AsSpan(0, length),
            _current.AsSpan(length, AesGcmBackend.TagSize),
            _plaintext.AsSpan(0, length),
            associatedData: default);
        if (!verified)
        {
            throw Errors.DecryptionFailed();
        }

        _plaintextLength = length;
        if (isLastChunk)
        {
            _finished = true;
        }
        else
        {
            _chunkIndex++;
            (_current, _next) = (_next, _current);
            _currentLength = _nextLength;
        }

        return _plaintext.AsMemory(0, length);
    }
}
