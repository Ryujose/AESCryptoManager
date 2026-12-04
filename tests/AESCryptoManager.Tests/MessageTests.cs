using System.Text;

namespace AESCryptoManager.Tests;

[TestClass]
public sealed class MessageTests
{
    private static readonly byte[] AssociatedData = Encoding.UTF8.GetBytes("slot-1");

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

    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(15)]
    [DataRow(16)]
    [DataRow(17)]
    [DataRow(1000)]
    [DataRow(100_000)]
    public void EncryptDecrypt_RoundTrips(int length)
    {
        byte[] plaintext = Data.Pattern(length);

        byte[] sealedData = _manager.Encrypt(plaintext);

        Assert.AreEqual(length + 34, sealedData.Length);
        Assert.AreEqual(Hex.Format(plaintext), Hex.Format(_manager.Decrypt(sealedData)));
    }

    [TestMethod]
    public void EncryptString_RoundTripsUnicode()
    {
        const string text = "Hola, ñandú 🐉 日本語\r\nline two\0end";

        Assert.AreEqual(text, _manager.DecryptString(_manager.EncryptString(text)));
        Assert.AreEqual(string.Empty, _manager.DecryptString(_manager.EncryptString(string.Empty)));
    }

    [TestMethod]
    public void EncryptString_RejectsUnpairedSurrogate_WithoutQuotingIt()
    {
        ArgumentException exception = Assert.ThrowsExactly<ArgumentException>(() => _manager.EncryptString("abc\uD800"));

        Assert.IsFalse(exception.Message.Contains("D800", StringComparison.OrdinalIgnoreCase));
    }

    [TestMethod]
    public void Output_StartsWithTheFormatHeader()
    {
        byte[] sealedData = _manager.Encrypt([1, 2, 3]);

        Assert.AreEqual("414553430101", Hex.Format(sealedData.AsSpan(0, 6)));
    }

    // Regression: the old library reused a caller-supplied fixed IV for every message.
    [TestMethod]
    public void Encrypt_SamePlaintextTwice_UsesDifferentNonces()
    {
        byte[] first = _manager.Encrypt([1, 2, 3]);
        byte[] second = _manager.Encrypt([1, 2, 3]);

        Assert.AreNotEqual(Hex.Format(first.AsSpan(6, 12)), Hex.Format(second.AsSpan(6, 12)));
        Assert.AreNotEqual(Hex.Format(first), Hex.Format(second));
    }

    // Regression: the old library used CBC without a MAC, so changed data went undetected.
    [TestMethod]
    public void Decrypt_DetectsEveryFlippedBit()
    {
        byte[] sealedData = _manager.Encrypt(Data.Pattern(10), AssociatedData);

        for (int index = 0; index < sealedData.Length; index++)
        {
            foreach (byte mask in new byte[] { 0x01, 0x80 })
            {
                byte[] tampered = Data.FlipBit(sealedData, index, mask);
                Expect.DecryptionFailure(() => _manager.Decrypt(tampered, AssociatedData));
            }
        }
    }

    [TestMethod]
    public void Decrypt_RejectsTruncatedData()
    {
        byte[] sealedData = _manager.Encrypt(Data.Pattern(10));

        for (int length = 0; length < sealedData.Length; length++)
        {
            byte[] truncated = sealedData.AsSpan(0, length).ToArray();
            Expect.DecryptionFailure(() => _manager.Decrypt(truncated));
        }
    }

    [TestMethod]
    public void Decrypt_RejectsExtraBytes()
    {
        byte[] sealedData = _manager.Encrypt(Data.Pattern(10));

        Expect.DecryptionFailure(() => _manager.Decrypt([.. sealedData, 0]));
    }

    [TestMethod]
    public void Decrypt_RejectsWrongKey()
    {
        byte[] sealedData = _manager.Encrypt(Data.Pattern(10));
        using EncryptionKey otherKey = EncryptionKey.Generate();

        Expect.DecryptionFailure(() => new CryptoManager(otherKey).Decrypt(sealedData));
    }

    [TestMethod]
    public void Decrypt_RejectsWrongOrMissingAssociatedData()
    {
        byte[] sealedData = _manager.Encrypt(Data.Pattern(10), AssociatedData);

        Assert.AreEqual(Hex.Format(Data.Pattern(10)), Hex.Format(_manager.Decrypt(sealedData, AssociatedData)));
        Expect.DecryptionFailure(() => _manager.Decrypt(sealedData));
        Expect.DecryptionFailure(() => _manager.Decrypt(sealedData, Encoding.UTF8.GetBytes("slot-2")));
        Expect.DecryptionFailure(() => _manager.Decrypt(_manager.Encrypt(Data.Pattern(10)), AssociatedData));
    }

    [TestMethod]
    public void Decrypt_RejectsOtherPayloadKinds()
    {
        byte[] value = _manager.EncryptValue(5);
        using var stream = new MemoryStream();
        _manager.Encrypt(new MemoryStream(Data.Pattern(10)), stream);

        Expect.DecryptionFailure(() => _manager.Decrypt(value));
        Expect.DecryptionFailure(() => _manager.Decrypt(stream.ToArray()));
    }

    [TestMethod]
    public void DecryptString_RejectsInvalidUtf8()
    {
        byte[] sealedData = _manager.Encrypt([0xFF, 0xFE, 0xFD]);

        Expect.DecryptionFailure(() => _manager.DecryptString(sealedData));
    }

    // Regression: the old library shared one cipher transform and a List<T> across Parallel.ForEach threads.
    [TestMethod]
    public void ConcurrentUse_IsSafe()
    {
        const int count = 2000;
        var sealedResults = new byte[count][];
        var decrypted = new int[count];

        Parallel.For(0, count, i => sealedResults[i] = _manager.Encrypt(BitConverter.GetBytes(i)));
        Parallel.For(0, count, i => decrypted[i] = BitConverter.ToInt32(_manager.Decrypt(sealedResults[i])));

        for (int i = 0; i < count; i++)
        {
            Assert.AreEqual(i, decrypted[i]);
        }

        Assert.AreEqual(count, sealedResults.Select(result => Hex.Format(result)).Distinct().Count());
    }

    [TestMethod]
    public void NullArguments_AreRejected()
    {
        Assert.ThrowsExactly<ArgumentNullException>(() => new CryptoManager(null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => _manager.EncryptString(null!));
    }
}
