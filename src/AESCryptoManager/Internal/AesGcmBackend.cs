using System.Security.Cryptography;
#if !NET
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
#endif

namespace AESCryptoManager.Internal;

/// <summary>
/// The only place that touches crypto primitives: one-shot AES-256-GCM and HKDF-SHA256.
/// net11.0 uses System.Security.Cryptography; netstandard2.1 (Unity) uses BouncyCastle, because
/// AesGcm throws PlatformNotSupportedException on Unity's Mono. Both produce identical bytes
/// (verified by the NIST and RFC 5869 known-answer tests on both builds).
/// </summary>
internal static class AesGcmBackend
{
    internal const int KeySize = 32;
    internal const int NonceSize = 12;
    internal const int TagSize = 16;

#if NET
    internal static void Encrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> associatedData)
    {
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
    }

    /// <summary>Returns false if the tag doesn't verify; <paramref name="plaintext"/> is then left zeroed.</summary>
    internal static bool TryDecrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintext,
        ReadOnlySpan<byte> associatedData)
    {
        using var aes = new AesGcm(key, TagSize);
        try
        {
            aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            return false;
        }
    }

    internal static void DeriveKey(
        ReadOnlySpan<byte> inputKey,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        Span<byte> output)
        => HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKey, output, salt, info);
#else
    // BouncyCastle's netstandard2.0 build only takes arrays. Every temporary array holding a key or
    // plaintext is wiped. BouncyCastle keeps its own copies inside KeyParameter and the AES key
    // schedule, which it can't wipe; those are left to the garbage collector.

    internal static void Encrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> associatedData)
    {
        byte[] input = plaintext.ToArray();
        byte[] output = new byte[plaintext.Length + TagSize];
        try
        {
            GcmBlockCipher cipher = CreateCipher(forEncryption: true, key, nonce, associatedData);
            int written = cipher.ProcessBytes(input, 0, input.Length, output, 0);
            cipher.DoFinal(output, written);
            output.AsSpan(0, plaintext.Length).CopyTo(ciphertext);
            output.AsSpan(plaintext.Length, TagSize).CopyTo(tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(output);
        }
    }

    /// <summary>Returns false if the tag doesn't verify; <paramref name="plaintext"/> is then left untouched.</summary>
    internal static bool TryDecrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintext,
        ReadOnlySpan<byte> associatedData)
    {
        byte[] input = new byte[ciphertext.Length + TagSize];
        ciphertext.CopyTo(input);
        tag.CopyTo(input.AsSpan(ciphertext.Length));

        // BouncyCastle releases decrypted bytes before it has checked the tag, so they stay in this
        // private buffer and are copied out only after DoFinal has verified everything.
        byte[] output = new byte[ciphertext.Length];
        try
        {
            GcmBlockCipher cipher = CreateCipher(forEncryption: false, key, nonce, associatedData);
            int written = cipher.ProcessBytes(input, 0, input.Length, output, 0);
            cipher.DoFinal(output, written);
            output.CopyTo(plaintext);
            return true;
        }
        catch (InvalidCipherTextException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(output);
        }
    }

    internal static void DeriveKey(
        ReadOnlySpan<byte> inputKey,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        Span<byte> output)
    {
        byte[] inputKeyCopy = inputKey.ToArray();
        byte[] derived = new byte[output.Length];
        try
        {
            var hkdf = new HkdfBytesGenerator(new Sha256Digest());
            hkdf.Init(new HkdfParameters(inputKeyCopy, salt.ToArray(), info.ToArray()));
            hkdf.GenerateBytes(derived, 0, derived.Length);
            derived.CopyTo(output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inputKeyCopy);
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    private static GcmBlockCipher CreateCipher(
        bool forEncryption,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        byte[] keyCopy = key.ToArray();
        try
        {
            var cipher = new GcmBlockCipher(AesUtilities.CreateEngine());
            cipher.Init(
                forEncryption,
                new AeadParameters(new KeyParameter(keyCopy), TagSize * 8, nonce.ToArray(), associatedData.ToArray()));
            return cipher;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }
#endif
}
