namespace AESCryptoManager.Tests;

[TestClass]
public sealed class EncryptionKeyTests
{
    [TestMethod]
    public void Generate_ReturnsDifferentRandomKeys()
    {
        using EncryptionKey first = EncryptionKey.Generate();
        using EncryptionKey second = EncryptionKey.Generate();

        Assert.AreNotEqual(Hex.Format(Export(first)), Hex.Format(Export(second)));
    }

    [TestMethod]
    public void FromBytes_KeepsTheBytes()
    {
        byte[] keyBytes = TestVectors.TestKeyBytes();

        using EncryptionKey key = EncryptionKey.FromBytes(keyBytes);

        Assert.AreEqual(Hex.Format(keyBytes), Hex.Format(Export(key)));
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(16)]
    [DataRow(31)]
    [DataRow(33)]
    public void FromBytes_RejectsWrongLength(int length) =>
        Assert.ThrowsExactly<ArgumentException>(() => EncryptionKey.FromBytes(new byte[length]));

    [TestMethod]
    public void FromBytes_CopiesTheInput()
    {
        byte[] keyBytes = TestVectors.TestKeyBytes();
        using EncryptionKey key = EncryptionKey.FromBytes(keyBytes);

        keyBytes[0] ^= 0xFF;

        Assert.AreEqual(Hex.Format(TestVectors.TestKeyBytes()), Hex.Format(Export(key)));
    }

    // Regression: the old library wiped Length * 2 bytes, overwriting memory past the end of the key.
    [TestMethod]
    public void Dispose_WipesExactlyTheKeyBytes_AndNothingElse()
    {
        byte[] callerBytes = TestVectors.TestKeyBytes();
        var key = EncryptionKey.FromBytes(callerBytes);
        byte[] buffer = key.BufferForTests;

        key.Dispose();

        Assert.AreEqual(EncryptionKey.SizeInBytes, buffer.Length);
        Assert.AreEqual(new string('0', 64), Hex.Format(buffer));
        Assert.AreEqual(Hex.Format(TestVectors.TestKeyBytes()), Hex.Format(callerBytes), "The caller's copy must be untouched.");
    }

    [TestMethod]
    public void DisposedKey_CannotBeUsed()
    {
        var key = EncryptionKey.Generate();
        var manager = new CryptoManager(key);
        key.Dispose();

        Assert.ThrowsExactly<ObjectDisposedException>(() => key.CopyTo(new byte[EncryptionKey.SizeInBytes]));
        Assert.ThrowsExactly<ObjectDisposedException>(() => manager.Encrypt([1, 2, 3]));
    }

    [TestMethod]
    public void CopyTo_RejectsShortDestination()
    {
        using EncryptionKey key = EncryptionKey.Generate();

        Assert.ThrowsExactly<ArgumentException>(() => key.CopyTo(new byte[EncryptionKey.SizeInBytes - 1]));
    }

    [TestMethod]
    public void ToString_DoesNotRevealTheKey()
    {
        using EncryptionKey key = EncryptionKey.FromBytes(TestVectors.TestKeyBytes());

        string text = key.ToString();

        Assert.IsFalse(text.Contains(Hex.Format(TestVectors.TestKeyBytes()), StringComparison.OrdinalIgnoreCase));
        Assert.IsFalse(text.Contains(Convert.ToBase64String(TestVectors.TestKeyBytes()), StringComparison.Ordinal));
    }

    private static byte[] Export(EncryptionKey key)
    {
        var bytes = new byte[EncryptionKey.SizeInBytes];
        key.CopyTo(bytes);
        return bytes;
    }
}
