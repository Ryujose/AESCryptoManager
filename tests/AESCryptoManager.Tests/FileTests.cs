using System.Text;

namespace AESCryptoManager.Tests;

[TestClass]
public sealed class FileTests
{
    private TempDirectory _directory = null!;
    private EncryptionKey _key = null!;
    private CryptoManager _manager = null!;

    [TestInitialize]
    public void CreateManager()
    {
        _directory = new TempDirectory();
        _key = EncryptionKey.FromBytes(TestVectors.TestKeyBytes());
        _manager = new CryptoManager(_key);
    }

    [TestCleanup]
    public void CleanUp()
    {
        _key.Dispose();
        _directory.Dispose();
    }

    [TestMethod]
    public void EncryptFile_DecryptFile_RoundTrip()
    {
        string source = WriteFile("save.json", Data.Pattern(200_000));
        string encrypted = _directory.PathOf("save.dat");
        string decrypted = _directory.PathOf("save.copy.json");

        _manager.EncryptFile(source, encrypted);
        _manager.DecryptFile(encrypted, decrypted);

        Assert.IsTrue(File.ReadAllBytes(source).AsSpan().SequenceEqual(File.ReadAllBytes(decrypted)));
    }

    // Regression: the old library's "delete original file" deleted the whole input folder.
    [TestMethod]
    public void FileApis_TouchOnlyTheirDestination()
    {
        string source = WriteFile(Path.Combine("in", "save.json"), Data.Pattern(1000));
        string sibling = WriteFile(Path.Combine("in", "other.txt"), Encoding.UTF8.GetBytes("keep me"));
        string encrypted = _directory.PathOf("out", "save.dat");
        string decrypted = _directory.PathOf("out", "save.json");

        _manager.EncryptFile(source, encrypted);
        _manager.DecryptFile(encrypted, decrypted);

        Assert.AreEqual("keep me", File.ReadAllText(sibling));
        Assert.IsTrue(Data.Pattern(1000).AsSpan().SequenceEqual(File.ReadAllBytes(source)));
        CollectionAssert.AreEquivalent(
            new[] { "save.dat", "save.json" },
            Directory.GetFiles(_directory.PathOf("out")).Select(Path.GetFileName).ToArray(),
            "Only the destination files may exist; no temporary files left behind.");
    }

    [TestMethod]
    public void EncryptFile_ReplacesAnExistingDestination()
    {
        string source = WriteFile("save.json", Data.Pattern(500));
        string encrypted = WriteFile("save.dat", Encoding.UTF8.GetBytes("old content"));
        string decrypted = _directory.PathOf("save.copy.json");

        _manager.EncryptFile(source, encrypted);
        _manager.DecryptFile(encrypted, decrypted);

        Assert.IsTrue(Data.Pattern(500).AsSpan().SequenceEqual(File.ReadAllBytes(decrypted)));
    }

    [TestMethod]
    public void EncryptFile_CreatesTheDestinationFolder()
    {
        string source = WriteFile("save.json", Data.Pattern(10));
        string encrypted = _directory.PathOf("new", "folder", "save.dat");

        _manager.EncryptFile(source, encrypted);

        Assert.IsTrue(File.Exists(encrypted));
    }

    [TestMethod]
    public void FileApis_RejectTheSameSourceAndDestination()
    {
        string path = WriteFile("save.json", Data.Pattern(10));

        Assert.ThrowsExactly<ArgumentException>(() => _manager.EncryptFile(path, path));
        Assert.ThrowsExactly<ArgumentException>(() => _manager.DecryptFile(path, path.ToUpperInvariant()));
        Assert.IsTrue(Data.Pattern(10).AsSpan().SequenceEqual(File.ReadAllBytes(path)));
    }

    [TestMethod]
    public void DecryptFile_Failure_LeavesNoOutput()
    {
        string encrypted = EncryptPattern("save.dat", 100_000);
        string decrypted = _directory.PathOf("save.json");
        using EncryptionKey otherKey = EncryptionKey.Generate();

        Expect.DecryptionFailure(() => new CryptoManager(otherKey).DecryptFile(encrypted, decrypted));

        Assert.IsFalse(File.Exists(decrypted));
        Assert.AreEqual(1, Directory.GetFiles(_directory.Root).Length, "No temporary files left behind.");
    }

    [TestMethod]
    public void DecryptFile_Failure_KeepsAnExistingDestination()
    {
        string encrypted = EncryptPattern("save.dat", 1000);
        File.WriteAllBytes(encrypted, Data.FlipBit(File.ReadAllBytes(encrypted), 100));
        string decrypted = WriteFile("save.json", Encoding.UTF8.GetBytes("previous"));

        Expect.DecryptionFailure(() => _manager.DecryptFile(encrypted, decrypted));

        Assert.AreEqual("previous", File.ReadAllText(decrypted));
    }

    [TestMethod]
    public async Task FileApisAsync_RoundTrip()
    {
        string source = WriteFile("save.json", Data.Pattern(150_000));
        string encrypted = _directory.PathOf("save.dat");
        string decrypted = _directory.PathOf("save.copy.json");

        await _manager.EncryptFileAsync(source, encrypted);
        await _manager.DecryptFileAsync(encrypted, decrypted);

        Assert.IsTrue(File.ReadAllBytes(source).AsSpan().SequenceEqual(File.ReadAllBytes(decrypted)));
    }

    [TestMethod]
    public async Task DecryptFileAsync_Failure_LeavesNoOutput()
    {
        string encrypted = EncryptPattern("save.dat", 1000);
        string decrypted = _directory.PathOf("save.json");
        using EncryptionKey otherKey = EncryptionKey.Generate();

        await Expect.DecryptionFailureAsync(() => new CryptoManager(otherKey).DecryptFileAsync(encrypted, decrypted));

        Assert.IsFalse(File.Exists(decrypted));
    }

    [TestMethod]
    public void AppendLines_CreatesTheFileThenAppends()
    {
        string path = _directory.PathOf("log.dat");

        _manager.AppendLines(path, ["first", "second"]);
        _manager.AppendLines(path, ["third"]);

        CollectionAssert.AreEqual(new[] { "first", "second", "third" }, _manager.ReadAllLines(path));
    }

    [TestMethod]
    public void AppendLines_NeverWritesPlaintextToDisk()
    {
        string path = _directory.PathOf("log.dat");
        const string secret = "PLAINTEXT-MARKER-4242";

        _manager.AppendLines(path, [secret]);
        _manager.AppendLines(path, [secret + " again"]);

        byte[] marker = Encoding.UTF8.GetBytes(secret);
        foreach (string file in Directory.GetFiles(_directory.Root, "*", SearchOption.AllDirectories))
        {
            Assert.AreEqual(-1, File.ReadAllBytes(file).AsSpan().IndexOf(marker), $"{Path.GetFileName(file)} contains plaintext.");
        }

        Assert.AreEqual(1, Directory.GetFiles(_directory.Root).Length, "No temporary files left behind.");
    }

    [TestMethod]
    public void AppendLines_WithWrongKey_KeepsTheFile()
    {
        string path = _directory.PathOf("log.dat");
        _manager.AppendLines(path, ["first"]);
        byte[] before = File.ReadAllBytes(path);
        using EncryptionKey otherKey = EncryptionKey.Generate();

        Expect.DecryptionFailure(() => new CryptoManager(otherKey).AppendLines(path, ["second"]));

        Assert.IsTrue(before.AsSpan().SequenceEqual(File.ReadAllBytes(path)));
        CollectionAssert.AreEqual(new[] { "first" }, _manager.ReadAllLines(path));
    }

    [TestMethod]
    public void AppendLines_HandlesContentAcrossManyChunks()
    {
        string path = _directory.PathOf("log.dat");
        string[] firstBatch = Enumerable.Range(0, 3000).Select(i => $"line {i:D5} {new string('x', 40)}").ToArray();
        string[] secondBatch = Enumerable.Range(3000, 2000).Select(i => $"line {i:D5} {new string('y', 40)}").ToArray();

        _manager.AppendLines(path, firstBatch);
        _manager.AppendLines(path, secondBatch);

        CollectionAssert.AreEqual(firstBatch.Concat(secondBatch).ToArray(), _manager.ReadAllLines(path));
    }

    [TestMethod]
    public void AppendLines_WritesNullAsAnEmptyLine()
    {
        string path = _directory.PathOf("log.dat");

        _manager.AppendLines(path, ["a", null!, "b"]);

        CollectionAssert.AreEqual(new[] { "a", string.Empty, "b" }, _manager.ReadAllLines(path));
    }

    [TestMethod]
    public async Task AppendLinesAsync_ReadAllLinesAsync_RoundTrip()
    {
        string path = _directory.PathOf("log.dat");

        await _manager.AppendLinesAsync(path, ["first"]);
        await _manager.AppendLinesAsync(path, ["second", "third"]);

        CollectionAssert.AreEqual(new[] { "first", "second", "third" }, await _manager.ReadAllLinesAsync(path));
    }

    [TestMethod]
    public void ReadAllLines_ReadsAnyEncryptedTextFile()
    {
        string source = WriteFile("notes.txt", Encoding.UTF8.GetBytes("one\r\ntwo\nthree"));
        string encrypted = _directory.PathOf("notes.dat");

        _manager.EncryptFile(source, encrypted);

        CollectionAssert.AreEqual(new[] { "one", "two", "three" }, _manager.ReadAllLines(encrypted));
    }

    private string WriteFile(string relativePath, byte[] content)
    {
        string path = _directory.PathOf(relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, content);
        return path;
    }

    private string EncryptPattern(string fileName, int length)
    {
        string path = _directory.PathOf(fileName);
        using (FileStream output = File.Create(path))
        {
            _manager.Encrypt(new MemoryStream(Data.Pattern(length)), output);
        }

        return path;
    }
}
