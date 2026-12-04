using System.Text;
using AESCryptoManager.App.Services;
using AESCryptoManager.App.ViewModels;
using AESCryptoManager.Tests;

namespace AESCryptoManager.App.Tests;

[TestClass]
public sealed class FilesViewModelTests
{
    private readonly FakePlatform _platform = new();
    private TempDirectory _directory = null!;
    private FilesViewModel _viewModel = null!;

    [TestInitialize]
    public void Create()
    {
        _directory = new TempDirectory();
        _viewModel = new FilesViewModel(new KeySession(new InMemoryKeyStore()), _platform, _platform);
    }

    [TestCleanup]
    public void CleanUp() => _directory.Dispose();

    [TestMethod]
    public async Task PickingAFile_SuggestsTheDestination()
    {
        _platform.OpenFiles.Enqueue(@"C:\saves\slot1.json");
        await _viewModel.PickSourceCommand.ExecuteAsync(null);
        Assert.AreEqual(@"C:\saves\slot1.json.aesc", _viewModel.DestinationPath);

        _platform.OpenFiles.Enqueue(@"C:\saves\slot1.json.aesc");
        await _viewModel.PickSourceCommand.ExecuteAsync(null);
        Assert.AreEqual(@"C:\saves\slot1.json", _viewModel.DestinationPath);
    }

    [TestMethod]
    public async Task EncryptThenDecrypt_RestoresTheFile()
    {
        string original = Write("slot1.json", Data.Pattern(150_000));
        _viewModel.SourcePath = original;
        _viewModel.DestinationPath = _directory.PathOf("slot1.json.aesc");
        await _viewModel.EncryptCommand.ExecuteAsync(null);
        Assert.IsFalse(_viewModel.IsError, _viewModel.Status);

        _viewModel.SourcePath = _directory.PathOf("slot1.json.aesc");
        _viewModel.DestinationPath = _directory.PathOf("slot1.copy.json");
        await _viewModel.DecryptCommand.ExecuteAsync(null);

        Assert.IsFalse(_viewModel.IsError, _viewModel.Status);
        Assert.IsTrue(File.ReadAllBytes(original).AsSpan().SequenceEqual(File.ReadAllBytes(_directory.PathOf("slot1.copy.json"))));
    }

    [TestMethod]
    public async Task ExistingDestination_IsReplacedOnlyAfterConfirmation()
    {
        _viewModel.SourcePath = Write("slot1.json", Data.Pattern(100));
        _viewModel.DestinationPath = Write("slot1.json.aesc", Encoding.UTF8.GetBytes("keep me"));
        _platform.ConfirmAnswer = false;

        await _viewModel.EncryptCommand.ExecuteAsync(null);

        CollectionAssert.AreEqual(new[] { "Replace file?" }, _platform.ConfirmTitles);
        Assert.AreEqual("keep me", File.ReadAllText(_viewModel.DestinationPath));
        Assert.AreEqual("Nothing was changed.", _viewModel.Status);
    }

    [TestMethod]
    public async Task MissingPaths_AreExplained()
    {
        await _viewModel.EncryptCommand.ExecuteAsync(null);
        Assert.AreEqual("Choose a file first.", _viewModel.Status);

        _viewModel.SourcePath = _directory.PathOf("missing.json");
        _viewModel.DestinationPath = _directory.PathOf("out.aesc");
        await _viewModel.EncryptCommand.ExecuteAsync(null);
        Assert.AreEqual("missing.json doesn't exist.", _viewModel.Status);
    }

    private string Write(string name, byte[] content)
    {
        string path = _directory.PathOf(name);
        File.WriteAllBytes(path, content);
        return path;
    }
}

[TestClass]
public sealed class BatchViewModelTests
{
    private readonly FakePlatform _platform = new();
    private TempDirectory _directory = null!;
    private KeySession _session = null!;
    private BatchViewModel _viewModel = null!;

    [TestInitialize]
    public void Create()
    {
        _directory = new TempDirectory();
        _session = new KeySession(new InMemoryKeyStore());
        _viewModel = new BatchViewModel(_session, _platform, _platform);
    }

    [TestCleanup]
    public void CleanUp() => _directory.Dispose();

    [TestMethod]
    public async Task EncryptsMatchingFiles_AndDecryptsThemBack()
    {
        string saves = Folder("saves");
        File.WriteAllBytes(Path.Combine(saves, "a.json"), Data.Pattern(10));
        File.WriteAllBytes(Path.Combine(saves, "b.json"), Data.Pattern(70_000, seed: 1));
        File.WriteAllBytes(Path.Combine(saves, "c.json"), []);
        File.WriteAllText(Path.Combine(saves, "notes.txt"), "not matched");

        _viewModel.SourceFolder = saves;
        _viewModel.DestinationFolder = _directory.PathOf("encrypted");
        _viewModel.SearchPattern = "*.json";
        await _viewModel.ProcessCommand.ExecuteAsync(null);

        Assert.AreEqual("Encrypted 3 file(s).", _viewModel.Status);
        Assert.AreEqual(3, _viewModel.Results.Count(result => result.Succeeded));
        CollectionAssert.AreEqual(
            new[] { "a.json.aesc", "b.json.aesc", "c.json.aesc" },
            Directory.GetFiles(_directory.PathOf("encrypted")).Select(Path.GetFileName).Order().ToArray());

        _viewModel.IsEncryptMode = false;
        _viewModel.SourceFolder = _directory.PathOf("encrypted");
        _viewModel.DestinationFolder = _directory.PathOf("decrypted");
        _viewModel.SearchPattern = "*.aesc";
        await _viewModel.ProcessCommand.ExecuteAsync(null);

        Assert.AreEqual("Decrypted 3 file(s).", _viewModel.Status);
        Assert.IsTrue(Data.Pattern(70_000, seed: 1).AsSpan().SequenceEqual(File.ReadAllBytes(_directory.PathOf("decrypted", "b.json"))));
        Assert.AreEqual(3.0, _viewModel.ProgressValue);
    }

    [TestMethod]
    public async Task AFailingFile_IsListed_AndTheRestCarryOn()
    {
        string encrypted = Folder("encrypted");
        string good = _directory.PathOf("good.json");
        File.WriteAllBytes(good, Data.Pattern(100));
        await _session.UseAsync(crypto => crypto.EncryptFileAsync(good, Path.Combine(encrypted, "good.json.aesc")));
        File.WriteAllBytes(Path.Combine(encrypted, "bad.json.aesc"), Data.Pattern(200));

        _viewModel.IsEncryptMode = false;
        _viewModel.SourceFolder = encrypted;
        _viewModel.DestinationFolder = _directory.PathOf("decrypted");
        await _viewModel.ProcessCommand.ExecuteAsync(null);

        Assert.AreEqual("Decrypted 1 of 2 file(s); 1 failed (see the list).", _viewModel.Status);
        BatchItemResult failure = _viewModel.Results.Single(result => !result.Succeeded);
        Assert.AreEqual("bad.json.aesc", failure.FileName);
        Assert.AreEqual(Expect.DecryptionFailedMessage, failure.Message);
        Assert.IsTrue(File.Exists(_directory.PathOf("decrypted", "good.json")));
        Assert.IsFalse(File.Exists(_directory.PathOf("decrypted", "bad.json")));
    }

    [TestMethod]
    public async Task ProcessingInPlace_IsRejected()
    {
        string saves = Folder("saves");
        File.WriteAllBytes(Path.Combine(saves, "a.json"), Data.Pattern(10));
        _viewModel.SourceFolder = saves;
        _viewModel.DestinationFolder = saves + Path.DirectorySeparatorChar;

        await _viewModel.ProcessCommand.ExecuteAsync(null);

        Assert.IsTrue(_viewModel.IsError);
        Assert.AreEqual(1, Directory.GetFiles(saves).Length);
    }

    [TestMethod]
    public async Task NonEmptyDestination_NeedsConfirmation()
    {
        string saves = Folder("saves");
        File.WriteAllBytes(Path.Combine(saves, "a.json"), Data.Pattern(10));
        string destination = Folder("out");
        File.WriteAllText(Path.Combine(destination, "a.json.aesc"), "keep me");
        _platform.ConfirmAnswer = false;
        _viewModel.SourceFolder = saves;
        _viewModel.DestinationFolder = destination;

        await _viewModel.ProcessCommand.ExecuteAsync(null);

        Assert.AreEqual("Nothing was changed.", _viewModel.Status);
        Assert.AreEqual("keep me", File.ReadAllText(Path.Combine(destination, "a.json.aesc")));
    }

    private string Folder(string name)
    {
        string path = _directory.PathOf(name);
        Directory.CreateDirectory(path);
        return path;
    }
}
