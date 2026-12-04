using System.Security.Cryptography;

namespace AESCryptoManager.Tests;

/// <summary>
/// Buffer size and parallelism change how streams are processed, never the bytes: every combination must
/// reproduce the pinned format vector, read what any other combination wrote, and catch the same attacks.
/// </summary>
[TestClass]
public sealed class StreamingOptionsTests
{
    private const int Chunk = 64 * 1024;
    private const int HeaderSize = 45;
    private const int SealedChunkSize = Chunk + 16;

    private EncryptionKey _key = null!;

    [TestInitialize]
    public void CreateKey() => _key = EncryptionKey.FromBytes(TestVectors.TestKeyBytes());

    [TestCleanup]
    public void DisposeKey() => _key.Dispose();

    [TestMethod]
    public void Default_IsOneChunkOnOneThread()
    {
        Assert.AreEqual(Chunk, StreamingOptions.Default.BufferSize);
        Assert.AreEqual(1, StreamingOptions.Default.MaxDegreeOfParallelism);
        Assert.AreSame(StreamingOptions.Default, new CryptoManager(_key).Options);
    }

    [TestMethod]
    public void BufferSize_IsRoundedUpToWholeChunks()
    {
        Assert.AreEqual(2 * Chunk, new StreamingOptions(100_000).BufferSize);
        Assert.AreEqual(Chunk, new StreamingOptions(Chunk).BufferSize);
        Assert.AreEqual(StreamingOptions.MaximumBufferSize, new StreamingOptions(StreamingOptions.MaximumBufferSize).BufferSize);
    }

    [TestMethod]
    public void OutOfRangeValues_AreRejected()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new StreamingOptions(Chunk - 1));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new StreamingOptions(StreamingOptions.MaximumBufferSize + 1));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new StreamingOptions(Chunk, maxDegreeOfParallelism: 0));
        Assert.ThrowsExactly<ArgumentNullException>(() => new CryptoManager(_key, (StreamingOptions)null!));
    }

    // The format doesn't depend on the options: the pinned v1 stream vector comes out byte for byte.
    [TestMethod]
    [DataRow(Chunk, 1)]
    [DataRow(2 * Chunk, 1)]
    [DataRow(3 * Chunk, 4)]
    [DataRow(1024 * 1024, 1)]
    [DataRow(1024 * 1024, 8)]
    [DataRow(16 * 1024 * 1024, 24)]
    public void EveryOption_ReproducesTheFormatVector(int bufferSize, int threads)
    {
        var options = new StreamingOptions(bufferSize, threads);
        using var encrypted = new MemoryStream();

        new CryptoManager(_key, options, new DeterministicRandom().Fill)
            .Encrypt(new MemoryStream(TestVectors.FormatStreamPlaintext()), encrypted);

        Assert.AreEqual(TestVectors.FormatStreamSha256, Hex.Format(SHA256.HashData(encrypted.ToArray())));
    }

    // Data written with one setting reads back with any other, including stream ends on and off buffer boundaries.
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(Chunk - 1)]
    [DataRow(Chunk)]
    [DataRow(Chunk + 1)]
    [DataRow(2 * Chunk)]
    [DataRow(3 * Chunk)]
    [DataRow(200_000)]
    [DataRow(1_100_000)]
    public void AnyOptions_ReadWhatAnyOtherOptionsWrote(int length)
    {
        byte[] plaintext = Data.Pattern(length);
        StreamingOptions[] all =
        [
            StreamingOptions.Default,
            new(2 * Chunk, 1),
            new(2 * Chunk, 4),
            new(3 * Chunk, 3),
            new(1024 * 1024, 8),
        ];

        foreach (StreamingOptions writer in all)
        {
            byte[] encrypted = Encrypt(plaintext, writer);
            foreach (StreamingOptions reader in all)
            {
                byte[] decrypted = Decrypt(encrypted, reader);
                Assert.IsTrue(plaintext.AsSpan().SequenceEqual(decrypted),
                    $"{length} bytes, written {writer.BufferSize}/{writer.MaxDegreeOfParallelism}, read {reader.BufferSize}/{reader.MaxDegreeOfParallelism}");
            }
        }
    }

    [TestMethod]
    [DataRow(2 * Chunk, 4)]
    [DataRow(1024 * 1024, 8)]
    public void ParallelProcessing_StillDetectsEveryAttack(int bufferSize, int threads)
    {
        var options = new StreamingOptions(bufferSize, threads);
        byte[] encrypted = Encrypt(Data.Pattern(5 * Chunk + 100), options); // 6 chunks

        // Tampering in the first, a middle and the last chunk.
        foreach (int position in new[] { HeaderSize + 5, HeaderSize + (3 * SealedChunkSize) + 7, encrypted.Length - 1 })
        {
            Expect.DecryptionFailure(() => Decrypt(Data.FlipBit(encrypted, position), options));
        }

        // Cut at chunk boundaries (including exactly at a buffer boundary), and inside a chunk.
        foreach (int chunks in new[] { 1, 2, 4, 5 })
        {
            Expect.DecryptionFailure(() => Decrypt(encrypted.AsSpan(0, HeaderSize + (chunks * SealedChunkSize)).ToArray(), options));
        }

        Expect.DecryptionFailure(() => Decrypt(encrypted.AsSpan(0, encrypted.Length - 1).ToArray(), options));
        Expect.DecryptionFailure(() => Decrypt([.. encrypted, 0], options));

        // Two chunks swapped.
        byte[] reordered = (byte[])encrypted.Clone();
        encrypted.AsSpan(HeaderSize + SealedChunkSize, SealedChunkSize).CopyTo(reordered.AsSpan(HeaderSize + (2 * SealedChunkSize)));
        encrypted.AsSpan(HeaderSize + (2 * SealedChunkSize), SealedChunkSize).CopyTo(reordered.AsSpan(HeaderSize + SealedChunkSize));
        Expect.DecryptionFailure(() => Decrypt(reordered, options));
    }

    [TestMethod]
    public async Task AsyncApi_WithParallelism_RoundTripsAndDetectsTampering()
    {
        var crypto = new CryptoManager(_key, new StreamingOptions(2 * Chunk, 4));
        byte[] plaintext = Data.Pattern(500_000);
        using var encrypted = new MemoryStream();
        using var decrypted = new MemoryStream();

        await crypto.EncryptAsync(new MemoryStream(plaintext), encrypted);
        await crypto.DecryptAsync(new MemoryStream(encrypted.ToArray()), decrypted);

        Assert.IsTrue(plaintext.AsSpan().SequenceEqual(decrypted.ToArray()));
        await Expect.DecryptionFailureAsync(() => crypto.DecryptAsync(new MemoryStream(Data.FlipBit(encrypted.ToArray(), 200_000)), new MemoryStream()));
    }

    [TestMethod]
    public async Task FileApis_WithParallelism_RoundTrip()
    {
        using var directory = new TempDirectory();
        var crypto = new CryptoManager(_key, new StreamingOptions(1024 * 1024, 8));
        string source = directory.PathOf("big.bin"), encrypted = directory.PathOf("big.bin.aesc"), decrypted = directory.PathOf("big.copy.bin");
        File.WriteAllBytes(source, Data.Pattern(3_000_000));

        crypto.EncryptFile(source, encrypted);
        await crypto.DecryptFileAsync(encrypted, decrypted);
        string log = directory.PathOf("log.aesc");
        string[] lines = Enumerable.Range(0, 20_000).Select(i => $"line {i:D6}").ToArray();
        crypto.AppendLines(log, lines.Take(10_000));
        await crypto.AppendLinesAsync(log, lines.Skip(10_000));

        Assert.IsTrue(File.ReadAllBytes(source).AsSpan().SequenceEqual(File.ReadAllBytes(decrypted)));
        CollectionAssert.AreEqual(lines, crypto.ReadAllLines(log));
        CollectionAssert.AreEqual(lines, new CryptoManager(_key).ReadAllLines(log), "Default options read it too.");
    }

    private byte[] Encrypt(byte[] plaintext, StreamingOptions options)
    {
        using var encrypted = new MemoryStream();
        new CryptoManager(_key, options).Encrypt(new MemoryStream(plaintext), encrypted);
        return encrypted.ToArray();
    }

    private byte[] Decrypt(byte[] encrypted, StreamingOptions options)
    {
        using var decrypted = new MemoryStream();
        new CryptoManager(_key, options).Decrypt(new MemoryStream(encrypted), decrypted);
        return decrypted.ToArray();
    }
}
