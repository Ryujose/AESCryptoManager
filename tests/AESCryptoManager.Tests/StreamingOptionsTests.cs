using System.Security.Cryptography;

namespace AESCryptoManager.Tests;

/// <summary>
/// Buffer size and parallelism change how streams are processed, never the bytes: every combination must
/// reproduce the pinned format vector, read what any other combination wrote, and catch the same attacks.
/// Buffers are stored in segments allocated as data arrives; the internal segment size is set small here so that
/// little data crosses many segment boundaries.
/// </summary>
[TestClass]
public sealed class StreamingOptionsTests
{
    private const int Chunk = 64 * 1024;
    private const int HeaderSize = 45;
    private const int SealedChunkSize = Chunk + 16;
    private const int MiB = 1024 * 1024;
    private const long Huge = StreamingOptions.MaximumBufferSize;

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
    public void AnySize_IsRoundedUpToWholeChunks()
    {
        Assert.AreEqual(Chunk, new StreamingOptions(1).BufferSize);
        Assert.AreEqual(Chunk, new StreamingOptions(Chunk - 1).BufferSize);
        Assert.AreEqual(Chunk, new StreamingOptions(Chunk).BufferSize);
        Assert.AreEqual(2 * Chunk, new StreamingOptions(100_000).BufferSize);
        Assert.AreEqual(5L * 1024 * MiB, new StreamingOptions(5L * 1024 * MiB).BufferSize, "Bigger than any array.");
        Assert.AreEqual(Huge, new StreamingOptions(Huge - 1).BufferSize);
        Assert.AreEqual(256L * 1024 * 1024 * MiB, new StreamingOptions(256L * 1024 * 1024 * MiB).BufferSize, "256 TiB (2^32 chunks, the most one stream holds) is allowed.");
    }

    [TestMethod]
    public void OutOfRangeValues_AreRejected()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new StreamingOptions(0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new StreamingOptions(-1));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new StreamingOptions(Huge + 1));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new StreamingOptions(Chunk, maxDegreeOfParallelism: 0));
        Assert.ThrowsExactly<ArgumentNullException>(() => new CryptoManager(_key, (StreamingOptions)null!));
    }

    // The format doesn't depend on the options: the pinned v1 stream vector comes out byte for byte.
    [TestMethod]
    [DataRow((long)Chunk, 1, 16)]
    [DataRow(2L * Chunk, 1, 1)]
    [DataRow(3L * Chunk, 4, 2)]
    [DataRow((long)MiB, 1, 16)]
    [DataRow((long)MiB, 8, 3)]
    [DataRow(16L * MiB, 24, 16)]
    [DataRow(5L * 1024 * MiB, 24, 16)]
    [DataRow(Huge, 4, 16)]
    [DataRow(Huge, 1, 1)]
    public void EveryOption_ReproducesTheFormatVector(long bufferSize, int threads, int chunksPerSegment)
    {
        var options = new StreamingOptions(bufferSize, threads, chunksPerSegment);
        using var encrypted = new MemoryStream();

        new CryptoManager(_key, options, new DeterministicRandom().Fill)
            .Encrypt(new MemoryStream(TestVectors.FormatStreamPlaintext()), encrypted);

        Assert.AreEqual(TestVectors.FormatStreamSha256, Hex.Format(SHA256.HashData(encrypted.ToArray())));
    }

    // Data written with one setting reads back with any other, including stream ends on and off buffer and
    // segment boundaries, and sources that return a few bytes per read.
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(Chunk - 1)]
    [DataRow(Chunk)]
    [DataRow(Chunk + 1)]
    [DataRow(2 * Chunk)]
    [DataRow(3 * Chunk)]
    [DataRow(4 * Chunk)]
    [DataRow(200_000)]
    [DataRow(1_100_000)]
    public void AnyOptions_ReadWhatAnyOtherOptionsWrote(int length)
    {
        byte[] plaintext = Data.Pattern(length);
        StreamingOptions[] all =
        [
            StreamingOptions.Default,
            new(2 * Chunk, 1),
            new(2 * Chunk, 4, 1),
            new(3 * Chunk, 3),
            new(5 * Chunk, 3, 2),
            new(MiB, 8),
            new(Huge, 8),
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

        // Partial reads land in the middle of segments.
        var segmented = new StreamingOptions(5 * Chunk, 3, 2);
        using var trickled = new MemoryStream();
        new CryptoManager(_key, segmented).Encrypt(new TrickleStream(new MemoryStream(plaintext), 7_777), trickled);
        using var output = new MemoryStream();
        new CryptoManager(_key, segmented).Decrypt(new TrickleStream(new MemoryStream(trickled.ToArray()), 9_999), output);
        Assert.IsTrue(plaintext.AsSpan().SequenceEqual(output.ToArray()), $"{length} bytes through partial reads");
    }

    [TestMethod]
    [DataRow(2L * Chunk, 4, 16)]
    [DataRow((long)MiB, 8, 16)]
    [DataRow(3L * Chunk, 4, 1)]
    [DataRow(5L * Chunk, 3, 2)]
    [DataRow(Huge, 4, 16)]
    public void ParallelProcessing_StillDetectsEveryAttack(long bufferSize, int threads, int chunksPerSegment)
    {
        var options = new StreamingOptions(bufferSize, threads, chunksPerSegment);
        byte[] encrypted = Encrypt(Data.Pattern(5 * Chunk + 100), options); // 6 chunks

        // Tampering in the first, a middle and the last chunk.
        foreach (int position in new[] { HeaderSize + 5, HeaderSize + (3 * SealedChunkSize) + 7, encrypted.Length - 1 })
        {
            Expect.DecryptionFailure(() => Decrypt(Data.FlipBit(encrypted, position), options));
        }

        // Cut at chunk boundaries (including exactly at a buffer boundary), and inside a chunk.
        foreach (int chunks in new[] { 1, 2, 3, 4, 5 })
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

    // Plaintext is handed out a segment at a time, but only once every chunk of its buffer has verified.
    [TestMethod]
    public async Task ABuffer_ReleasesNoPlaintext_UntilAllOfItVerifies()
    {
        var options = new StreamingOptions(4 * Chunk, 4, chunksPerSegment: 1);
        byte[] encrypted = Encrypt(Data.Pattern((10 * Chunk) + 5), options); // 11 chunks: buffers of 4, 4 and 3

        foreach ((int tamperedChunk, int releasedChunks) in new[] { (3, 0), (5, 4), (10, 8) })
        {
            using var output = new MemoryStream();
            await Expect.DecryptionFailureAsync(() => new CryptoManager(_key, options).DecryptAsync(
                new MemoryStream(Data.FlipBit(encrypted, HeaderSize + (tamperedChunk * SealedChunkSize) + 9)), output));
            Assert.AreEqual(releasedChunks * Chunk, output.Length, $"Chunk {tamperedChunk} tampered: only the buffers before it are released.");
        }
    }

    // A buffer far bigger than the data takes memory only for the data, so "the whole file at once" is safe to ask for.
    [TestMethod]
    public void HugeBuffer_TakesMemoryOnlyForTheData()
    {
        var options = new StreamingOptions(Huge); // one thread: every allocation is on this thread
        byte[] plaintext = Data.Pattern(300_000);

        long before = GC.GetAllocatedBytesForCurrentThread();
        byte[] decrypted = Decrypt(Encrypt(plaintext, options), options);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        // One 4 MiB segment for each of the four buffers (plaintext and sealed, writing and reading), plus the streams.
        Assert.IsTrue(plaintext.AsSpan().SequenceEqual(decrypted));
        Assert.IsLessThan(24L * MiB, allocated, $"{allocated:N0} bytes allocated to encrypt and decrypt 300 KB with a 256 TiB buffer.");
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
        var crypto = new CryptoManager(_key, new StreamingOptions(MiB, 8));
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

    // Progress counts bytes of the source and ends at its size; a small buffer still reports only about once per MiB.
    [TestMethod]
    [DataRow((long)Chunk, 1, 16)]
    [DataRow(3L * Chunk, 4, 2)]
    [DataRow((long)MiB, 8, 16)]
    [DataRow(Huge, 8, 16)]
    public async Task AsyncStreamApis_ReportProgress_UpToTheSourceSize(long bufferSize, int threads, int chunksPerSegment)
    {
        var crypto = new CryptoManager(_key, new StreamingOptions(bufferSize, threads, chunksPerSegment));
        byte[] plaintext = Data.Pattern(3_000_000);
        using var encrypted = new MemoryStream();

        var reports = new Reports();
        await crypto.EncryptAsync(new MemoryStream(plaintext), encrypted, reports);
        reports.AssertProgressUpTo(plaintext.Length);

        reports = new Reports();
        using var decrypted = new MemoryStream();
        await crypto.DecryptAsync(new MemoryStream(encrypted.ToArray()), decrypted, reports);
        reports.AssertProgressUpTo(encrypted.Length);
        Assert.IsTrue(plaintext.AsSpan().SequenceEqual(decrypted.ToArray()));
    }

    [TestMethod]
    public async Task EmptyStreams_ReportTheirWholeSize()
    {
        var crypto = new CryptoManager(_key);
        using var encrypted = new MemoryStream();

        var reports = new Reports();
        await crypto.EncryptAsync(new MemoryStream(), encrypted, reports);
        CollectionAssert.AreEqual(new long[] { 0 }, reports.Values);

        reports = new Reports();
        await crypto.DecryptAsync(new MemoryStream(encrypted.ToArray()), new MemoryStream(), reports);
        CollectionAssert.AreEqual(new[] { encrypted.Length }, reports.Values, "Header and the empty final chunk.");
    }

    [TestMethod]
    public async Task AsyncFileApis_ReportProgress_UpToTheFileSize()
    {
        using var directory = new TempDirectory();
        var crypto = new CryptoManager(_key, new StreamingOptions(MiB, 4));
        string source = directory.PathOf("video.mp4"), encrypted = directory.PathOf("video.mp4.aesc"), decrypted = directory.PathOf("video (decrypted).mp4");
        File.WriteAllBytes(source, Data.Pattern(2_500_000));

        var reports = new Reports();
        await crypto.EncryptFileAsync(source, encrypted, reports);
        reports.AssertProgressUpTo(new FileInfo(source).Length);

        reports = new Reports();
        await crypto.DecryptFileAsync(encrypted, decrypted, reports);
        reports.AssertProgressUpTo(new FileInfo(encrypted).Length);

        string log = directory.PathOf("notes.aesc");
        reports = new Reports();
        await crypto.AppendLinesAsync(log, ["first"], reports);
        CollectionAssert.AreEqual(new long[] { 0 }, reports.Values, "A new log has nothing to re-encrypt.");

        await crypto.AppendLinesAsync(log, Enumerable.Range(0, 100_000).Select(i => $"line {i:D6}"));
        long logSize = new FileInfo(log).Length;
        reports = new Reports();
        await crypto.AppendLinesAsync(log, ["last"], reports);
        reports.AssertProgressUpTo(logSize);

        reports = new Reports();
        string[] lines = await crypto.ReadAllLinesAsync(log, reports);
        Assert.AreEqual(100_002, lines.Length);
        reports.AssertProgressUpTo(new FileInfo(log).Length);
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

    /// <summary>Records reports as they happen (unlike <see cref="Progress{T}"/>, which posts them later).</summary>
    private sealed class Reports : IProgress<long>
    {
        public List<long> Values { get; } = [];

        public void Report(long value) => Values.Add(value);

        public void AssertProgressUpTo(long total)
        {
            Assert.AreEqual(total, Values[^1], "The last report is the whole source.");
            for (int i = 1; i < Values.Count; i++)
            {
                Assert.IsGreaterThan(Values[i - 1], Values[i], "Reports only grow.");
            }

            Assert.IsTrue(Values.Count >= 2 && Values.Count <= (total / MiB) + 2, $"{Values.Count} reports for {total:N0} bytes: about one per MiB.");
        }
    }
}
