using System.Security.Cryptography;

namespace AESCryptoManager.Internal;

internal static class Errors
{
    /// <summary>
    /// The one message for every decryption failure: wrong key, wrong associated data, tampered,
    /// truncated or foreign data all look the same, so failures reveal nothing about the cause.
    /// </summary>
    internal const string DecryptionFailedMessage = "The data could not be decrypted.";

    internal static CryptographicException DecryptionFailed() => new(DecryptionFailedMessage);
}
