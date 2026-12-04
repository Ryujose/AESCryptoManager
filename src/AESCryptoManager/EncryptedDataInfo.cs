using System.Diagnostics.CodeAnalysis;
using AESCryptoManager.Internal;

namespace AESCryptoManager;

/// <summary>What encrypted data holds, as stored in its header.</summary>
public enum EncryptedDataKind
{
    /// <summary>Bytes or text, from <c>Encrypt</c> or <c>EncryptString</c>.</summary>
    Message = 1,

    /// <summary>A stream or file, from <c>Encrypt(Stream, Stream)</c>, <c>EncryptFile</c> or <c>AppendLines</c>.</summary>
    Stream = 2,

    /// <summary>A typed value, from <c>EncryptValue</c>.</summary>
    Value = 3,
}

/// <summary>
/// Describes encrypted data from its structure alone, without the key: format version, kind and sizes.
/// It reveals nothing secret, and it can't tell whether the data is intact: only decrypting with the
/// right key proves that.
/// </summary>
public sealed class EncryptedDataInfo
{
    private EncryptedDataInfo(EncryptedDataKind kind, long encryptedLength, long plaintextLength, long chunkCount)
    {
        Kind = kind;
        EncryptedLength = encryptedLength;
        PlaintextLength = plaintextLength;
        ChunkCount = chunkCount;
    }

    /// <summary>The data format version (see docs/format-v1.md).</summary>
    public int FormatVersion { get; } = Header.Version1;

    /// <summary>What the data holds.</summary>
    public EncryptedDataKind Kind { get; }

    /// <summary>The size of the encrypted data, in bytes.</summary>
    public long EncryptedLength { get; }

    /// <summary>
    /// The size of the original data, in bytes. For a typed value, the size of its encoding
    /// (for example 4 for an <see cref="int"/>, 9 for a <see cref="DateTime"/>).
    /// </summary>
    public long PlaintextLength { get; }

    /// <summary>The number of 64 KiB chunks for a stream; 1 for messages and values.</summary>
    public long ChunkCount { get; }

    /// <summary>Reads the structure of encrypted data held in memory.</summary>
    /// <param name="data">All of the encrypted data.</param>
    /// <param name="info">The description, or null if the data isn't in a format this library produces.</param>
    /// <returns>True if the data looks like this library's format.</returns>
    public static bool TryRead(ReadOnlySpan<byte> data, [NotNullWhen(true)] out EncryptedDataInfo? info) =>
        TryDescribe(data.Slice(0, Math.Min(data.Length, Header.Size)), data.Length, out info);

    /// <summary>
    /// Reads the structure of encrypted data from <paramref name="data"/>, from its current position to the end.
    /// Only the header is read; the position is restored afterwards.
    /// </summary>
    /// <param name="data">A seekable stream, such as a <see cref="FileStream"/>.</param>
    /// <param name="info">The description, or null if the data isn't in a format this library produces.</param>
    /// <returns>True if the data looks like this library's format.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="data"/> doesn't support seeking.</exception>
    public static bool TryRead(Stream data, [NotNullWhen(true)] out EncryptedDataInfo? info)
    {
        Guard.NotNull(data, nameof(data));
        if (!data.CanSeek)
        {
            throw new ArgumentException("The stream must support seeking.", nameof(data));
        }

        long start = data.Position;
        var header = new byte[Header.Size];
        int read = StreamIO.ReadFully(data, header);
        data.Position = start;
        return TryDescribe(header.AsSpan(0, read), data.Length - start, out info);
    }

    private static bool TryDescribe(ReadOnlySpan<byte> header, long length, [NotNullWhen(true)] out EncryptedDataInfo? info)
    {
        info = null;
        if (Header.Matches(header, PayloadKind.Message) && length >= MessageFormat.Overhead)
        {
            info = new EncryptedDataInfo(EncryptedDataKind.Message, length, length - MessageFormat.Overhead, 1);
        }
        else if (Header.Matches(header, PayloadKind.Value) && length >= MessageFormat.Overhead + 1)
        {
            info = new EncryptedDataInfo(EncryptedDataKind.Value, length, length - MessageFormat.Overhead - 1, 1);
        }
        else if (Header.Matches(header, PayloadKind.Stream))
        {
            // Every chunk but the last is exactly ChunkCiphertextSize; the last holds at least a tag.
            long body = length - StreamFormat.HeaderSize;
            long chunks = (body + StreamFormat.ChunkCiphertextSize - 1) / StreamFormat.ChunkCiphertextSize;
            long lastChunk = body - ((chunks - 1) * StreamFormat.ChunkCiphertextSize);
            if (body >= AesGcmBackend.TagSize && lastChunk >= AesGcmBackend.TagSize && chunks <= (long)uint.MaxValue + 1)
            {
                info = new EncryptedDataInfo(EncryptedDataKind.Stream, length, body - (chunks * AesGcmBackend.TagSize), chunks);
            }
        }

        return info is not null;
    }
}
