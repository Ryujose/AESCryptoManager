using System.Security.Cryptography;

namespace AESCryptoManager;

/// <summary>
/// A 256-bit AES key. Dispose it to wipe the key bytes from memory.
/// </summary>
/// <remarks>
/// <para>The key bytes never appear in <see cref="ToString"/>, exceptions or logs. To store a key,
/// copy it out with <see cref="CopyTo"/> and protect it yourself (for example with
/// <c>WindowsKeyStore</c> on Windows, or a platform keystore in Unity).</para>
/// <para>On .NET 11 the bytes live in a pinned array, so the garbage collector never leaves stray
/// copies behind; on Unity they live in a normal array.</para>
/// </remarks>
public sealed class EncryptionKey : IDisposable
{
    /// <summary>The key size: 32 bytes (256 bits).</summary>
    public const int SizeInBytes = 32;

    private readonly byte[] _bytes;
    private bool _disposed;

    private EncryptionKey(byte[] bytes) => _bytes = bytes;

    /// <summary>Creates a new key from a cryptographically secure random number generator.</summary>
    /// <returns>A new random key.</returns>
    public static EncryptionKey Generate()
    {
        var key = new EncryptionKey(AllocateKeyBuffer());
        RandomNumberGenerator.Fill(key._bytes);
        return key;
    }

    /// <summary>Creates a key from bytes stored earlier. The bytes are copied; the caller still owns <paramref name="keyBytes"/>.</summary>
    /// <param name="keyBytes">Exactly <see cref="SizeInBytes"/> bytes.</param>
    /// <returns>A key holding a copy of <paramref name="keyBytes"/>.</returns>
    /// <exception cref="ArgumentException"><paramref name="keyBytes"/> is not exactly 32 bytes long.</exception>
    public static EncryptionKey FromBytes(ReadOnlySpan<byte> keyBytes)
    {
        if (keyBytes.Length != SizeInBytes)
        {
            throw new ArgumentException($"An encryption key must be exactly {SizeInBytes} bytes.", nameof(keyBytes));
        }

        var key = new EncryptionKey(AllocateKeyBuffer());
        keyBytes.CopyTo(key._bytes);
        return key;
    }

    /// <summary>Copies the key bytes to <paramref name="destination"/>, so you can store the key yourself.</summary>
    /// <param name="destination">At least <see cref="SizeInBytes"/> bytes. Wipe it when you're done.</param>
    /// <exception cref="ArgumentException"><paramref name="destination"/> is shorter than 32 bytes.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public void CopyTo(Span<byte> destination)
    {
        if (destination.Length < SizeInBytes)
        {
            throw new ArgumentException($"The destination must be at least {SizeInBytes} bytes.", nameof(destination));
        }

        Bytes.CopyTo(destination);
    }

    /// <summary>Wipes the key bytes. The key can't be used afterwards.</summary>
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_bytes);
        _disposed = true;
    }

    /// <summary>Describes the key without revealing it.</summary>
    /// <returns>A fixed description; never the key bytes.</returns>
    public override string ToString() => "EncryptionKey (AES-256)";

    internal ReadOnlySpan<byte> Bytes => _disposed ? throw new ObjectDisposedException(nameof(EncryptionKey)) : _bytes;

    /// <summary>The underlying array, for tests that check it is wiped exactly.</summary>
    internal byte[] BufferForTests => _bytes;

    private static byte[] AllocateKeyBuffer() =>
#if NET
        GC.AllocateArray<byte>(SizeInBytes, pinned: true);
#else
        new byte[SizeInBytes];
#endif
}
