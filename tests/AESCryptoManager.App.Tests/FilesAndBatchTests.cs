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
        _viewModel = new FilesViewModel(new KeySession(new InMemoryKeyStore()), new MemoryBufferViewModel(new InMemorySettingsStore()), _platform, _platform);
    }

    [TestCleanup]
    public void CleanUp() => _directory.Dispose();

    // Regression: one shared pair of inputs meant Decrypt, right after Encrypt, acted on the original photo
    // and offered to replace the .aesc; and decrypting next to the original suggested the original's name.
    [TestMethod]
    public async Task EncryptThenDecrypt_UseSeparateInputs_AndNeverReplaceTheOriginal()
    {
        string original = Write("WhatsApp Image 2026-12-01 at 21.59.37.jpeg", Data.Pattern(50_000));
        _platform.OpenFiles.Enqueue(original);
        await _viewModel.PickEncryptSourceCommand.ExecuteAsync(null);
        await _viewModel.EncryptCommand.ExecuteAsync(null);
        Assert.IsFalse(_viewModel.IsError, _viewModel.Status);
        Assert.AreEqual(string.Empty, _viewModel.DecryptSourcePath, "Encrypting doesn't touch the decrypt inputs.");

        _platform.OpenFiles.Enqueue(original + ".aesc");
        await _viewModel.PickDecryptSourceCommand.ExecuteAsync(null);
        Assert.AreEqual(_directory.PathOf("WhatsApp Image 2026-12-01 at 21.59.37 (decrypted).jpeg"), _viewModel.DecryptDestinationPath);
        await _viewModel.DecryptCommand.ExecuteAsync(null);

        Assert.IsFalse(_viewModel.IsError, _viewModel.Status);
        Assert.AreEqual(0, _platform.ConfirmTitles.Count, "Nothing should need replacing.");
        Assert.IsTrue(Data.Pattern(50_000).AsSpan().SequenceEqual(File.ReadAllBytes(original)), "The original is untouched.");
        Assert.IsTrue(Data.Pattern(50_000).AsSpan().SequenceEqual(File.ReadAllBytes(_viewModel.DecryptDestinationPath)));
    }

    [TestMethod]
    public async Task PickingFiles_SuggestsFreeDestinations()
    {
        string original = Write("photo.jpeg", Data.Pattern(100));
        Write("photo.jpeg.aesc", Data.Pattern(10));

        _platform.OpenFiles.Enqueue(original);
        await _viewModel.PickEncryptSourceCommand.ExecuteAsync(null);
        _platform.OpenFiles.Enqueue(@"C:\saves\slot1.json.aesc");
        await _viewModel.PickDecryptSourceCommand.ExecuteAsync(null);

        Assert.AreEqual(_directory.PathOf("photo (2).jpeg.aesc"), _viewModel.EncryptDestinationPath);
        Assert.AreEqual(@"C:\saves\slot1.json", _viewModel.DecryptDestinationPath);
    }

    [TestMethod]
    public async Task DecryptingAFileThatIsNotEncrypted_SaysSo()
    {
        _viewModel.DecryptSourcePath = Write("photo.jpeg", Data.Pattern(100));
        _viewModel.DecryptDestinationPath = _directory.PathOf("out.jpeg");

        await _viewModel.DecryptCommand.ExecuteAsync(null);

        Assert.IsTrue(_viewModel.IsError);
        Assert.Contains("isn't an encrypted file", _viewModel.Status);
        Assert.IsFalse(File.Exists(_viewModel.DecryptDestinationPath));
    }

    [TestMethod]
    public async Task DecryptingEncryptedText_PointsToTheTextPage()
    {
        using EncryptionKey key = EncryptionKey.Generate();
        _viewModel.DecryptSourcePath = Write("note.aesc", new CryptoManager(key).EncryptString("hi"));
        _viewModel.DecryptDestinationPath = _directory.PathOf("note.txt");

        await _viewModel.DecryptCommand.ExecuteAsync(null);

        Assert.Contains("Text page", _viewModel.Status);
    }

    [TestMethod]
    public async Task ExistingDestination_IsReplacedOnlyAfterConfirmation()
    {
        _viewModel.EncryptSourcePath = Write("slot1.json", Data.Pattern(100));
        _viewModel.EncryptDestinationPath = Write("slot1.json.aesc", Encoding.UTF8.GetBytes("keep me"));
        _platform.ConfirmAnswer = false;

        await _viewModel.EncryptCommand.ExecuteAsync(null);

        CollectionAssert.AreEqual(new[] { "Replace file?" }, _platform.ConfirmTitles);
        Assert.AreEqual("keep me", File.ReadAllText(_viewModel.EncryptDestinationPath));
        Assert.AreEqual("Nothing was changed.", _viewModel.Status);
    }

    [TestMethod]
    public async Task MissingOrSamePaths_AreExplained()
    {
        await _viewModel.EncryptCommand.ExecuteAsync(null);
        Assert.AreEqual("Choose a file to encrypt first.", _viewModel.Status);

        _viewModel.EncryptSourcePath = Write("a.json", Data.Pattern(10));
        _viewModel.EncryptDestinationPath = _viewModel.EncryptSourcePath;
        await _viewModel.EncryptCommand.ExecuteAsync(null);
        Assert.AreEqual("Save the result under a different name than the file itself.", _viewModel.Status);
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
        _viewModel = new BatchViewModel(_session, new MemoryBufferViewModel(new InMemorySettingsStore()), _platform, _platform);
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
        Assert.AreEqual(100.0, _viewModel.Progress.Percent, "Progress counts every byte of every file.");
        Assert.IsFalse(_viewModel.Progress.IsVisible);
        Assert.AreEqual(string.Empty, _viewModel.Progress.Detail);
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
