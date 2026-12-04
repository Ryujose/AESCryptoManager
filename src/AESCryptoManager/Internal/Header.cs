namespace AESCryptoManager.Internal;

/// <summary>What a sealed payload contains. Stored in byte 5 of the header (see docs/format-v1.md).</summary>
internal enum PayloadKind : byte
{
    /// <summary>Bytes or UTF-8 text from Encrypt / EncryptString.</summary>
    Message = 1,

    /// <summary>A chunked stream or file.</summary>
    Stream = 2,

    /// <summary>A typed value from EncryptValue: a <see cref="ValueTag"/> byte followed by the value.</summary>
    Value = 3,
}

/// <summary>
/// The 6-byte header that starts every payload: ASCII "AESC", format version, payload kind.
/// It is always authenticated, so it can't be changed without decryption failing.
/// </summary>
internal static class Header
{
    internal const int Size = 6;
    internal const byte Version1 = 1;

    private static ReadOnlySpan<byte> Magic => "AESC"u8;

    internal static void Write(Span<byte> destination, PayloadKind kind)
    {
        Magic.CopyTo(destination);
        destination[4] = Version1;
        destination[5] = (byte)kind;
    }

    internal static bool Matches(ReadOnlySpan<byte> source, PayloadKind kind) =>
        source.Length >= Size
        && source.Slice(0, Magic.Length).SequenceEqual(Magic)
        && source[4] == Version1
        && source[5] == (byte)kind;
}
