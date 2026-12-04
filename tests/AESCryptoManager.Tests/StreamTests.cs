namespace AESCryptoManager.Tests;

[TestClass]
public sealed class StreamTests
{
    private const int HeaderSize = 45;
    private const int SealedChunkSize = 65536 + 16;

    private EncryptionKey _key = null!;
    private CryptoManager _manager = null!;

    [TestInitialize]
    public void CreateManager()
    {
        _key = EncryptionKey.FromBytes(TestVectors.TestKeyBytes());
        _manager = new CryptoManager(_key);
    }

    [TestCleanup]
    public void DisposeKey() => _key.Dispose();

    // Regression: the old library wrote whole buffers instead of the bytes read, adding garbage at the end.
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(65535)]
    [DataRow(65536)]
    [DataRow(65537)]
    [DataRow(131072)]
    [DataRow(150_000)]
    public void EncryptDecrypt_RoundTripsExactly(int length)
    {
        byte[] plaintext = Data.Pattern(length);

        byte[] encrypted = EncryptToArray(plaintext);
        byte[] decrypted = DecryptToArray(encrypted);

        int chunks = length == 0 ? 1 : (length + 65535) / 65536;
        Assert.AreEqual(HeaderSize + length + (16 * chunks), encrypted.Length);
        Assert.AreEqual(length, decrypted.Length);
        Assert.IsTrue(plaintext.AsSpan().SequenceEqual(decrypted));
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(65536)]
    [DataRow(150_000)]
    public async Task EncryptDecryptAsync_RoundTripsExactly(int length)
    {
        byte[] plaintext = Data.Pattern(length);
        using var encrypted = new MemoryStream();
        using var decrypted = new MemoryStream();

        await _manager.EncryptAsync(new MemoryStream(plaintext), encrypted);
        encrypted.Position = 0;
        await _manager.DecryptAsync(encrypted, decrypted);

        Assert.IsTrue(plaintext.AsSpan().SequenceEqual(decrypted.ToArray()));
    }

    [TestMethod]
    public async Task AsyncOutput_DecryptsWithTheSyncApi()
    {
        byte[] plaintext = Data.Pattern(70_000);
        using var asyncEncrypted = new MemoryStream();

        await _manager.EncryptAsync(new MemoryStream(plaintext), asyncEncrypted);

        Assert.IsTrue(plaintext.AsSpan().SequenceEqual(DecryptToArray(asyncEncrypted.ToArray())));
    }

    [TestMethod]
    public void PartialReads_AreHandled()
    {
        byte[] plaintext = Data.Pattern(140_000);
        using var encrypted = new MemoryStream();
        using var decrypted = new MemoryStream();

        _manager.Encrypt(new TrickleStream(new MemoryStream(plaintext), 7), encrypted);
        _manager.Decrypt(new TrickleStream(new MemoryStream(encrypted.ToArray()), 5), decrypted);

        Assert.IsTrue(plaintext.AsSpan().SequenceEqual(decrypted.ToArray()));
    }

    [TestMethod]
    public void Decrypt_DetectsTamperingAnywhere()
    {
        byte[] encrypted = EncryptToArray(Data.Pattern(150_000));
        int[] positions =
        [
            0,                                     // magic
            4,                                     // version
            5,                                     // kind
            10,                                    // salt
            40,                                    // nonce prefix
            HeaderSize,                            // first chunk, ciphertext
            HeaderSize + SealedChunkSize - 1,      // first chunk, tag
            HeaderSize + SealedChunkSize + 100,    // second chunk
            encrypted.Length - 1,                  // last chunk, tag
        ];

        foreach (int position in positions)
        {
            byte[] tampered = Data.FlipBit(encrypted, position);
            Expect.DecryptionFailure(() => DecryptToArray(tampered));
        }
    }

    [TestMethod]
    public void Decrypt_DetectsMissingChunks()
    {
        byte[] encrypted = EncryptToArray(Data.Pattern(150_000));

        // Cut exactly at chunk boundaries: what's left still looks like whole chunks.
        Expect.DecryptionFailure(() => DecryptToArray(encrypted.AsSpan(0, HeaderSize + (2 * SealedChunkSize)).ToArray()));
        Expect.DecryptionFailure(() => DecryptToArray(encrypted.AsSpan(0, HeaderSize + SealedChunkSize).ToArray()));
        Expect.DecryptionFailure(() => DecryptToArray(encrypted.AsSpan(0, HeaderSize).ToArray()));
        Expect.DecryptionFailure(() => DecryptToArray([]));
    }

    [TestMethod]
    public void Decrypt_DetectsTruncationInsideAChunk()
    {
        byte[] encrypted = EncryptToArray(Data.Pattern(150_000));

        Expect.DecryptionFailure(() => DecryptToArray(encrypted.AsSpan(0, encrypted.Length - 1).ToArray()));
        Expect.DecryptionFailure(() => DecryptToArray(encrypted.AsSpan(0, HeaderSize + 10).ToArray()));
    }

    [TestMethod]
    public void Decrypt_DetectsExtraData()
    {
        byte[] encrypted = EncryptToArray(Data.Pattern(65536));

        Expect.DecryptionFailure(() => DecryptToArray([.. encrypted, 0]));
        Expect.DecryptionFailure(() => DecryptToArray([.. encrypted, .. new byte[SealedChunkSize]]));
    }

    [TestMethod]
    public void Decrypt_DetectsReorderedChunks()
    {
        byte[] encrypted = EncryptToArray(Data.Pattern(150_000));
        byte[] reordered = (byte[])encrypted.Clone();
        encrypted.AsSpan(HeaderSize, SealedChunkSize).CopyTo(reordered.AsSpan(HeaderSize + SealedChunkSize));
        encrypted.AsSpan(HeaderSize + SealedChunkSize, SealedChunkSize).CopyTo(reordered.AsSpan(HeaderSize));

        Expect.DecryptionFailure(() => DecryptToArray(reordered));
    }

    [TestMethod]
    public void Decrypt_DetectsChunksFromAnotherStream()
    {
        byte[] plaintext = Data.Pattern(150_000);
        byte[] first = EncryptToArray(plaintext);
        byte[] second = EncryptToArray(plaintext);
        byte[] mixed = (byte[])first.Clone();
        second.AsSpan(HeaderSize + SealedChunkSize, SealedChunkSize).CopyTo(mixed.AsSpan(HeaderSize + SealedChunkSize));

        Expect.DecryptionFailure(() => DecryptToArray(mixed));
    }

    [TestMethod]
    public void Decrypt_RejectsWrongKey()
    {
        byte[] encrypted = EncryptToArray(Data.Pattern(100));
        using EncryptionKey otherKey = EncryptionKey.Generate();

        Expect.DecryptionFailure(() => new CryptoManager(otherKey).Decrypt(new MemoryStream(encrypted), new MemoryStream()));
    }

    [TestMethod]
    public void Decrypt_RejectsMessagePayloads()
    {
        byte[] message = _manager.Encrypt(Data.Pattern(100));

        Expect.DecryptionFailure(() => DecryptToArray(message));
    }

    [TestMethod]
    public async Task DecryptAsync_RejectsTamperedData()
    {
        byte[] tampered = Data.FlipBit(EncryptToArray(Data.Pattern(1000)), 60);

        await Expect.DecryptionFailureAsync(() => _manager.DecryptAsync(new MemoryStream(tampered), new MemoryStream()));
    }

    [TestMethod]
    public void Encrypt_LeavesBothStreamsOpen()
    {
        using var source = new MemoryStream(Data.Pattern(10));
        using var destination = new MemoryStream();

        _manager.Encrypt(source, destination);

        Assert.IsTrue(source.CanRead);
        Assert.IsTrue(destination.CanWrite);
    }

    private byte[] EncryptToArray(byte[] plaintext)
    {
        using var encrypted = new MemoryStream();
        _manager.Encrypt(new MemoryStream(plaintext), encrypted);
        return encrypted.ToArray();
    }

    private byte[] DecryptToArray(byte[] encrypted)
    {
        using var decrypted = new MemoryStream();
        _manager.Decrypt(new MemoryStream(encrypted), decrypted);
        return decrypted.ToArray();
    }
}
