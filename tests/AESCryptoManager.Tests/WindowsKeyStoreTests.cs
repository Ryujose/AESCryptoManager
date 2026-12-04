#if WINDOWS
using System.Security.Cryptography;
using Microsoft.Win32;

namespace AESCryptoManager.Tests;

/// <summary>
/// Uses a unique, test-only registry key under HKCU and deletes it afterwards. Runs only against the
/// net11.0-windows build.
/// </summary>
[TestClass]
public sealed class WindowsKeyStoreTests
{
    private string _registryPath = null!;
    private WindowsKeyStore _store = null!;

    [TestInitialize]
    public void CreateStore()
    {
        _registryPath = @"Software\AESCryptoManager.Tests-" + Guid.NewGuid().ToString("N");
        _store = new WindowsKeyStore(_registryPath);
    }

    [TestCleanup]
    public void DeleteRegistryKey() =>
        Registry.CurrentUser.DeleteSubKeyTree(_registryPath, throwOnMissingSubKey: false);

    [TestMethod]
    public void GetOrCreate_ReturnsTheSameKeyEveryTime()
    {
        using EncryptionKey first = _store.GetOrCreate("save-key");
        using EncryptionKey second = _store.GetOrCreate("save-key");

        Assert.AreEqual(Hex.Format(Export(first)), Hex.Format(Export(second)));
    }

    [TestMethod]
    public void SavedKey_IsReadBack()
    {
        using EncryptionKey key = EncryptionKey.FromBytes(TestVectors.TestKeyBytes());

        _store.Save("save-key", key);

        Assert.IsTrue(_store.TryGet("save-key", out EncryptionKey? loaded));
        using (loaded)
        {
            Assert.AreEqual(Hex.Format(TestVectors.TestKeyBytes()), Hex.Format(Export(loaded)));
        }
    }

    [TestMethod]
    public void TryGet_MissingKey_ReturnsFalse()
    {
        Assert.IsFalse(_store.TryGet("missing", out EncryptionKey? key));
        Assert.IsNull(key);
    }

    // Regression: the old RegistryManager stored raw keys as plain text.
    [TestMethod]
    public void StoredValue_IsNotThePlainKey()
    {
        using EncryptionKey key = EncryptionKey.FromBytes(TestVectors.TestKeyBytes());
        _store.Save("save-key", key);

        byte[] stored = ReadRawValue("save-key");

        Assert.AreEqual(-1, stored.AsSpan().IndexOf(TestVectors.TestKeyBytes()), "The stored value contains the raw key.");
    }

    [TestMethod]
    public void GetNames_ListsStoredKeysAlphabetically()
    {
        Assert.AreEqual(0, _store.GetNames().Count, "A store that was never written to has no keys.");

        using (_store.GetOrCreate("zeta"))
        using (_store.GetOrCreate("Alpha"))
        using (_store.GetOrCreate("beta"))
        {
        }

        CollectionAssert.AreEqual(new[] { "Alpha", "beta", "zeta" }, _store.GetNames().ToArray());
    }

    [TestMethod]
    public void Delete_RemovesTheKey()
    {
        using (_store.GetOrCreate("save-key"))
        {
        }

        Assert.IsTrue(_store.Delete("save-key"));
        Assert.IsFalse(_store.TryGet("save-key", out _));
        Assert.IsFalse(_store.Delete("save-key"));
    }

    [TestMethod]
    public void StoredValue_IsBoundToItsName()
    {
        using (_store.GetOrCreate("original"))
        {
        }

        using (RegistryKey registryKey = Registry.CurrentUser.OpenSubKey(_registryPath, writable: true)!)
        {
            registryKey.SetValue("copy", ReadRawValue("original"), RegistryValueKind.Binary);
        }

        Assert.ThrowsExactly<CryptographicException>(() => _store.TryGet("copy", out _));
    }

    [TestMethod]
    public void CorruptValue_IsReported_AndNeverOverwritten()
    {
        byte[] corrupt = [1, 2, 3, 4, 5];
        using (RegistryKey registryKey = Registry.CurrentUser.CreateSubKey(_registryPath, writable: true))
        {
            registryKey.SetValue("save-key", corrupt, RegistryValueKind.Binary);
        }

        Assert.ThrowsExactly<CryptographicException>(() => _store.TryGet("save-key", out _));
        Assert.ThrowsExactly<CryptographicException>(() => _store.GetOrCreate("save-key"));
        Assert.AreEqual(Hex.Format(corrupt), Hex.Format(ReadRawValue("save-key")));
    }

    [TestMethod]
    public void StoredKey_EncryptsAndDecrypts()
    {
        byte[] sealedData;
        using (EncryptionKey key = _store.GetOrCreate("save-key"))
        {
            sealedData = new CryptoManager(key).EncryptString("player data");
        }

        using EncryptionKey reloaded = _store.GetOrCreate("save-key");
        Assert.AreEqual("player data", new CryptoManager(reloaded).DecryptString(sealedData));
    }

    [TestMethod]
    public void InvalidArguments_AreRejected()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new WindowsKeyStore(string.Empty));
        Assert.ThrowsExactly<ArgumentException>(() => new WindowsKeyStore(@"\\"));
        Assert.ThrowsExactly<ArgumentException>(() => _store.GetOrCreate(string.Empty));
        Assert.ThrowsExactly<ArgumentNullException>(() => _store.Save("name", null!));
    }

    private byte[] ReadRawValue(string name)
    {
        using RegistryKey registryKey = Registry.CurrentUser.OpenSubKey(_registryPath)!;
        return (byte[])registryKey.GetValue(name)!;
    }

    private static byte[] Export(EncryptionKey key)
    {
        var bytes = new byte[EncryptionKey.SizeInBytes];
        key.CopyTo(bytes);
        return bytes;
    }
}
#endif
