namespace AESCryptoManager.Tests;

[TestClass]
public sealed class EncryptedDataInfoTests
{
    private EncryptionKey _key = null!;
    private CryptoManager _manager = null!;

    [TestInitialize]
    public void CreateManager()
    {
        _key = EncryptionKey.Generate();
        _manager = new CryptoManager(_key);
    }

    [TestCleanup]
    public void DisposeKey() => _key.Dispose();

    [TestMethod]
    [DataRow(0)]
    [DataRow(26)]
    public void Message_IsDescribed(int length)
    {
        byte[] sealedData = _manager.Encrypt(Data.Pattern(length));

        Assert.IsTrue(EncryptedDataInfo.TryRead(sealedData, out EncryptedDataInfo? info));
        Assert.AreEqual(1, info.FormatVersion);
        Assert.AreEqual(EncryptedDataKind.Message, info.Kind);
        Assert.AreEqual(sealedData.Length, info.EncryptedLength);
        Assert.AreEqual(length, info.PlaintextLength);
        Assert.AreEqual(1, info.ChunkCount);
    }

    [TestMethod]
    public void Value_ReportsTheSizeOfItsEncoding()
    {
        Assert.IsTrue(EncryptedDataInfo.TryRead(_manager.EncryptValue(42), out EncryptedDataInfo? intInfo));
        Assert.IsTrue(EncryptedDataInfo.TryRead(_manager.EncryptValue(DateTime.UtcNow), out EncryptedDataInfo? dateInfo));

        Assert.AreEqual(EncryptedDataKind.Value, intInfo.Kind);
        Assert.AreEqual(4, intInfo.PlaintextLength);
        Assert.AreEqual(9, dateInfo.PlaintextLength);
    }

    [TestMethod]
    [DataRow(0, 1)]
    [DataRow(1, 1)]
    [DataRow(65536, 1)]
    [DataRow(65537, 2)]
    [DataRow(150_000, 3)]
    public void Stream_IsDescribed(int length, int expectedChunks)
    {
        using var encrypted = new MemoryStream();
        _manager.Encrypt(new MemoryStream(Data.Pattern(length)), encrypted);

        Assert.IsTrue(EncryptedDataInfo.TryRead(encrypted.ToArray(), out EncryptedDataInfo? info));
        Assert.AreEqual(EncryptedDataKind.Stream, info.Kind);
        Assert.AreEqual(encrypted.Length, info.EncryptedLength);
        Assert.AreEqual(length, info.PlaintextLength);
        Assert.AreEqual(expectedChunks, info.ChunkCount);
    }

    [TestMethod]
    public void StreamOverload_ReadsFromThePositionAndRestoresIt()
    {
        using var data = new MemoryStream();
        data.Write([9, 9, 9]);
        _manager.Encrypt(new MemoryStream(Data.Pattern(1000)), data);
        data.Position = 3;

        Assert.IsTrue(EncryptedDataInfo.TryRead(data, out EncryptedDataInfo? info));

        Assert.AreEqual(3, data.Position);
        Assert.AreEqual(1000, info.PlaintextLength);
    }

    [TestMethod]
    public void OtherData_IsNotRecognized()
    {
        byte[] message = _manager.Encrypt(Data.Pattern(10));
        using var stream = new MemoryStream();
        _manager.Encrypt(new MemoryStream(Data.Pattern(10)), stream);
        byte[] encryptedStream = stream.ToArray();

        Assert.IsFalse(EncryptedDataInfo.TryRead([], out _));
        Assert.IsFalse(EncryptedDataInfo.TryRead("hello, world, not encrypted"u8, out _));
        Assert.IsFalse(EncryptedDataInfo.TryRead(Data.FlipBit(message, 0), out _), "wrong magic");
        Assert.IsFalse(EncryptedDataInfo.TryRead(Data.FlipBit(message, 4, 0x02), out _), "unknown version");
        Assert.IsFalse(EncryptedDataInfo.TryRead(Data.FlipBit(message, 5, 0x04), out _), "unknown kind");
        Assert.IsFalse(EncryptedDataInfo.TryRead(message.AsSpan(0, 33), out _), "too short for a message");
        Assert.IsFalse(EncryptedDataInfo.TryRead(encryptedStream.AsSpan(0, 60), out _), "too short for a stream");
        Assert.IsFalse(EncryptedDataInfo.TryRead([.. new byte[65552 + 45 - 6], .. new byte[5]], out _), "header-less zeros");
    }

    [TestMethod]
    public void StreamWithAnImpossibleLastChunk_IsNotRecognized()
    {
        using var stream = new MemoryStream();
        _manager.Encrypt(new MemoryStream(Data.Pattern(65536)), stream);

        // One full chunk followed by 5 stray bytes: too small to be a chunk.
        Assert.IsFalse(EncryptedDataInfo.TryRead([.. stream.ToArray(), 1, 2, 3, 4, 5], out _));
    }

    [TestMethod]
    public void NonSeekableStream_IsRejected() =>
        Assert.ThrowsExactly<ArgumentException>(() => EncryptedDataInfo.TryRead(new TrickleStream(new MemoryStream(), 1), out _));
}
