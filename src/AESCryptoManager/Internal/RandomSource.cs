using System.Security.Cryptography;

namespace AESCryptoManager.Internal;

/// <summary>Fills a buffer with random bytes. Production code always uses <see cref="RandomSource.Secure"/>.</summary>
internal delegate void RandomFill(Span<byte> destination);

internal static class RandomSource
{
    /// <summary>Cryptographically secure random bytes for nonces and salts.</summary>
    internal static readonly RandomFill Secure = RandomNumberGenerator.Fill;
}
