using System.Buffers.Binary;

namespace AESCryptoManager.Internal;

/// <summary>
/// Stream layout (format v1), the same construction as Google Tink's AES-GCM-HKDF streaming AEAD:
/// <code>
/// header (45) = "AESC" | version | kind | salt (32) | nonce prefix (7)
/// chunk       = AES-256-GCM(chunkKey, nonce, up to 64 KiB of plaintext) | tag (16)
/// chunkKey    = HKDF-SHA256(key, salt, info: first 6 header bytes)
/// nonce       = nonce prefix (7) | chunk index (4, big-endian) | last-chunk flag (1)
/// </code>
/// Every chunk but the last holds exactly 64 KiB of plaintext; the last holds 0 to 64 KiB and has
/// the flag set, so truncation, reordering and chunks taken from other streams are all detected.
/// </summary>
internal static class StreamFormat
{
    internal const int SaltOffset = Header.Size;
    internal const int SaltSize = 32;
    internal const int NoncePrefixOffset = SaltOffset + SaltSize;
    internal const int NoncePrefixSize = 7;
    internal const int HeaderSize = NoncePrefixOffset + NoncePrefixSize;

    internal const int ChunkPlaintextSize = 64 * 1024;
    internal const int ChunkCiphertextSize = ChunkPlaintextSize + AesGcmBackend.TagSize;

    internal static void DeriveChunkKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> header, Span<byte> chunkKey) =>
        AesGcmBackend.DeriveKey(
            key,
            salt: header.Slice(SaltOffset, SaltSize),
            info: header.Slice(0, Header.Size),
            chunkKey);

    internal static void BuildNonce(ReadOnlySpan<byte> noncePrefix, uint chunkIndex, bool isLastChunk, Span<byte> nonce)
    {
        noncePrefix.CopyTo(nonce);
        BinaryPrimitives.WriteUInt32BigEndian(nonce.Slice(NoncePrefixSize, sizeof(uint)), chunkIndex);
        nonce[NoncePrefixSize + sizeof(uint)] = isLastChunk ? (byte)1 : (byte)0;
    }
}
