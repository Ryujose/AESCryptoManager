using System.Security.Cryptography;
using System.Text;
using AESCryptoManager.Internal;

namespace AESCryptoManager;

/// <summary>
/// Encrypts and decrypts bytes, text, typed values, streams and files with AES-256-GCM.
/// </summary>
/// <remarks>
/// <para>Every call picks a fresh random nonce, so encrypting the same data twice gives different
/// results. The output is self-describing (data format v1) and authenticated: any change to it is
/// detected.</para>
/// <para>Optional <c>associatedData</c> binds a result to a context, such as a save-slot id: it isn't
/// stored in the output, and decryption succeeds only with the same associated data.</para>
/// <para>Every decryption failure (wrong key, wrong associated data, tampered, truncated, or not
/// produced by this library) throws <see cref="CryptographicException"/> with the same message, so
/// failures reveal nothing about the cause.</para>
/// <para>Instances are thread-safe and cheap. A <see cref="CryptoManager"/> doesn't own its
/// <see cref="EncryptionKey"/>: dispose the key yourself, and not while the manager is in use.</para>
/// <para>One key can safely encrypt about 4 billion bytes/text/value messages, the limit for AES-GCM
/// with random nonces. Streams and files derive their own key, so they don't count toward it.</para>
/// </remarks>
public sealed partial class CryptoManager
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly EncryptionKey _key;
    private readonly RandomFill _random;

    /// <summary>Creates a manager that encrypts and decrypts with <paramref name="key"/>.</summary>
    /// <param name="key">The key. The manager doesn't take ownership of it.</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    public CryptoManager(EncryptionKey key)
        : this(key, StreamingOptions.Default, RandomSource.Secure)
    {
    }

    /// <summary>Creates a manager that encrypts and decrypts with <paramref name="key"/>, processing streams and files with <paramref name="options"/>.</summary>
    /// <param name="key">The key. The manager doesn't take ownership of it.</param>
    /// <param name="options">Buffer size and parallelism for streams and files; the encrypted bytes don't depend on them.</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> or <paramref name="options"/> is null.</exception>
    public CryptoManager(EncryptionKey key, StreamingOptions options)
        : this(key, Guard.NotNull(options, nameof(options)), RandomSource.Secure)
    {
    }

    /// <summary>Test hook: lets tests replace the random source to reproduce exact outputs.</summary>
    internal CryptoManager(EncryptionKey key, RandomFill random)
        : this(key, StreamingOptions.Default, random)
    {
    }

    /// <summary>Test hook with options.</summary>
    internal CryptoManager(EncryptionKey key, StreamingOptions options, RandomFill random)
    {
        _key = Guard.NotNull(key, nameof(key));
        Options = options;
        _random = random;
    }

    /// <summary>How streams and files are processed: buffer size and parallelism.</summary>
    public StreamingOptions Options { get; }

    /// <summary>Encrypts bytes.</summary>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted data: 34 bytes longer than <paramref name="plaintext"/>.</returns>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default) =>
        MessageFormat.Seal(_key.Bytes, PayloadKind.Message, plaintext, associatedData, _random);

    /// <summary>Decrypts data produced by <see cref="Encrypt(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>.</summary>
    /// <param name="sealedData">The encrypted data.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original bytes.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted.</exception>
    public byte[] Decrypt(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default) =>
        MessageFormat.Open(_key.Bytes, PayloadKind.Message, sealedData, associatedData);

    /// <summary>Encrypts text as UTF-8.</summary>
    /// <param name="text">The text to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted text.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="text"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="text"/> contains an unpaired surrogate.</exception>
    public byte[] EncryptString(string text, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] utf8 = EncodeUtf8(Guard.NotNull(text, nameof(text)), nameof(text));
        try
        {
            return Encrypt(utf8, associatedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    /// <summary>Decrypts text produced by <see cref="EncryptString"/>.</summary>
    /// <param name="sealedData">The encrypted text.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original text.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted.</exception>
    public string DecryptString(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] utf8 = Decrypt(sealedData, associatedData);
        try
        {
            return DecodeUtf8(utf8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    private static byte[] EncodeUtf8(string text, string parameterName)
    {
        try
        {
            return StrictUtf8.GetBytes(text);
        }
        catch (EncoderFallbackException)
        {
            // Not chained: the original message quotes the offending character from the plaintext.
            throw new ArgumentException("The text contains an unpaired surrogate and can't be encoded as UTF-8.", parameterName);
        }
    }

    private static string DecodeUtf8(ReadOnlySpan<byte> utf8)
    {
        try
        {
            return StrictUtf8.GetString(utf8);
        }
        catch (DecoderFallbackException)
        {
            // Not chained: the original message quotes bytes from the plaintext.
            throw Errors.DecryptionFailed();
        }
    }
}
