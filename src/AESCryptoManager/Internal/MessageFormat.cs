namespace AESCryptoManager.Internal;

/// <summary>
/// Single-message layout (format v1): header (6) | nonce (12) | ciphertext (n) | tag (16).
/// The AES-GCM associated data is the header followed by the caller's associated data.
/// </summary>
internal static class MessageFormat
{
    internal const int NonceOffset = Header.Size;
    internal const int CiphertextOffset = NonceOffset + AesGcmBackend.NonceSize;
    internal const int Overhead = CiphertextOffset + AesGcmBackend.TagSize;

    internal static byte[] Seal(
        ReadOnlySpan<byte> key,
        PayloadKind kind,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData,
        RandomFill random)
    {
        if (plaintext.Length > int.MaxValue - Overhead)
        {
            throw new ArgumentException(
                "The data is too large to encrypt as one message; encrypt it as a stream instead.",
                nameof(plaintext));
        }

        var sealedData = new byte[Overhead + plaintext.Length];
        Span<byte> output = sealedData;
        Header.Write(output, kind);

        Span<byte> nonce = output.Slice(NonceOffset, AesGcmBackend.NonceSize);
        random(nonce);

        AesGcmBackend.Encrypt(
            key,
            nonce,
            plaintext,
            output.Slice(CiphertextOffset, plaintext.Length),
            output.Slice(CiphertextOffset + plaintext.Length, AesGcmBackend.TagSize),
            CombineAssociatedData(output.Slice(0, Header.Size), associatedData));

        return sealedData;
    }

    /// <summary>Returns the plaintext; the caller wipes it when it's no longer needed.</summary>
    internal static byte[] Open(
        ReadOnlySpan<byte> key,
        PayloadKind kind,
        ReadOnlySpan<byte> sealedData,
        ReadOnlySpan<byte> associatedData)
    {
        if (sealedData.Length < Overhead || !Header.Matches(sealedData, kind))
        {
            throw Errors.DecryptionFailed();
        }

        int length = sealedData.Length - Overhead;
        var plaintext = new byte[length];
        bool verified = AesGcmBackend.TryDecrypt(
            key,
            sealedData.Slice(NonceOffset, AesGcmBackend.NonceSize),
            sealedData.Slice(CiphertextOffset, length),
            sealedData.Slice(CiphertextOffset + length, AesGcmBackend.TagSize),
            plaintext,
            CombineAssociatedData(sealedData.Slice(0, Header.Size), associatedData));

        return verified ? plaintext : throw Errors.DecryptionFailed();
    }

    private static byte[] CombineAssociatedData(ReadOnlySpan<byte> header, ReadOnlySpan<byte> associatedData)
    {
        var combined = new byte[header.Length + associatedData.Length];
        header.CopyTo(combined);
        associatedData.CopyTo(combined.AsSpan(header.Length));
        return combined;
    }
}
