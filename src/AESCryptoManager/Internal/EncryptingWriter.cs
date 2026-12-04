using System.Security.Cryptography;

namespace AESCryptoManager.Internal;

/// <summary>
/// Turns plaintext pushed into it into a format v1 stream on <c>destination</c> (see <see cref="StreamFormat"/>).
/// A full chunk is sealed only once more data arrives, so the final chunk can carry the last-chunk flag;
/// <see cref="Complete"/> seals it. Not thread-safe; one writer per stream.
/// </summary>
internal sealed class EncryptingWriter : IDisposable
{
    private readonly Stream _destination;
    private readonly byte[] _header = new byte[StreamFormat.HeaderSize];
    private readonly byte[] _chunkKey = new byte[AesGcmBackend.KeySize];
    private readonly byte[] _plaintext = new byte[StreamFormat.ChunkPlaintextSize];
    private readonly byte[] _sealedChunk = new byte[StreamFormat.ChunkCiphertextSize];
    private int _buffered;
    private uint _chunkIndex;
    private bool _headerWritten;
    private bool _completed;

    internal EncryptingWriter(EncryptionKey key, Stream destination, RandomFill random)
    {
        _destination = destination;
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
                _destination.Write(SealChunk(isLastChunk: false).Span);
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
                await _destination.WriteAsync(SealChunk(isLastChunk: false), cancellationToken).ConfigureAwait(false);
            }

            int count = Math.Min(data.Length, _plaintext.Length - _buffered);
            data.Span.Slice(0, count).CopyTo(_plaintext.AsSpan(_buffered));
            _buffered += count;
            data = data.Slice(count);
        }
    }

    /// <summary>Seals whatever is buffered (possibly nothing) as the last chunk.</summary>
    internal void Complete()
    {
        Write(ReadOnlySpan<byte>.Empty);
        _destination.Write(SealChunk(isLastChunk: true).Span);
    }

    internal async Task CompleteAsync(CancellationToken cancellationToken)
    {
        await WriteAsync(ReadOnlyMemory<byte>.Empty, cancellationToken).ConfigureAwait(false);
        await _destination.WriteAsync(SealChunk(isLastChunk: true), cancellationToken).ConfigureAwait(false);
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

    private ReadOnlyMemory<byte> SealChunk(bool isLastChunk)
    {
        ThrowIfCompleted();
        if (!isLastChunk && _chunkIndex == uint.MaxValue)
        {
            throw new InvalidOperationException("The data is too large to encrypt as one stream.");
        }

        Span<byte> nonce = stackalloc byte[AesGcmBackend.NonceSize];
        StreamFormat.BuildNonce(
            _header.AsSpan(StreamFormat.NoncePrefixOffset, StreamFormat.NoncePrefixSize),
            _chunkIndex,
            isLastChunk,
            nonce);

        int length = _buffered;
        AesGcmBackend.Encrypt(
            _chunkKey,
            nonce,
            _plaintext.AsSpan(0, length),
            _sealedChunk.AsSpan(0, length),
            _sealedChunk.AsSpan(length, AesGcmBackend.TagSize),
            associatedData: default);

        CryptographicOperations.ZeroMemory(_plaintext.AsSpan(0, length));
        _buffered = 0;
        _completed = isLastChunk;
        if (!isLastChunk)
        {
            _chunkIndex++;
        }

        return _sealedChunk.AsMemory(0, length + AesGcmBackend.TagSize);
    }
}
