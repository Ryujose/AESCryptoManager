using System.Diagnostics;
using System.Reflection;
using System.Text;
using AESCryptoManager.App.Services;
using AESCryptoManager.App.ViewModels;
using AESCryptoManager.Tests;

namespace AESCryptoManager.App.Tests;

[TestClass]
public sealed class LogViewModelTests
{
    private TempDirectory _directory = null!;
    private LogViewModel _viewModel = null!;

    [TestInitialize]
    public void Create()
    {
        _directory = new TempDirectory();
        _viewModel = new LogViewModel(
            new KeySession(new InMemoryKeyStore()),
            new MemoryBufferViewModel(new InMemorySettingsStore()),
            new FakePlatform(),
            _directory.PathOf("logs", "notes.aesc"),
            () => new DateTime(2026, 12, 4, 9, 15, 0));
    }

    [TestCleanup]
    public void CleanUp() => _directory.Dispose();

    [TestMethod]
    public async Task Entries_AreAppendedWithATimestamp()
    {
        _viewModel.NewEntry = "Level 3 cleared";
        await _viewModel.AddCommand.ExecuteAsync(null);
        _viewModel.NewEntry = "Found the\r\nsecret door";
        await _viewModel.AddCommand.ExecuteAsync(null);

        CollectionAssert.AreEqual(
            new[] { "2026-12-04 09:15  Level 3 cleared", "2026-12-04 09:15  Found the secret door" },
            _viewModel.Entries.ToArray());
        Assert.AreEqual(string.Empty, _viewModel.NewEntry);
        Assert.AreEqual(100.0, _viewModel.Progress.Percent, "Reading the log back reports every byte of it.");
        Assert.IsFalse(_viewModel.Progress.IsVisible);
    }

    [TestMethod]
    public async Task TheLogFile_NeverContainsPlaintext()
    {
        _viewModel.NewEntry = "PLAINTEXT-MARKER-77";

        await _viewModel.AddCommand.ExecuteAsync(null);

        byte[] file = File.ReadAllBytes(_viewModel.LogFilePath);
        Assert.AreEqual(-1, file.AsSpan().IndexOf(Encoding.UTF8.GetBytes("PLAINTEXT-MARKER-77")));
    }

    [TestMethod]
    public async Task Load_WithNoFileYet_ExplainsItWillBeCreated()
    {
        await _viewModel.LoadCommand.ExecuteAsync(null);

        Assert.IsFalse(_viewModel.IsError);
        Assert.AreEqual(0, _viewModel.Entries.Count);
        Assert.Contains("add an entry to create it", _viewModel.Status);
    }

    [TestMethod]
    public async Task EmptyEntry_IsRejected()
    {
        _viewModel.NewEntry = "   ";

        await _viewModel.AddCommand.ExecuteAsync(null);

        Assert.AreEqual("Write something to add first.", _viewModel.Status);
        Assert.IsFalse(File.Exists(_viewModel.LogFilePath));
    }
}

[TestClass]
public sealed class InspectViewModelTests
{
    private readonly FakePlatform _platform = new();
    private InspectViewModel _viewModel = null!;

    [TestInitialize]
    public void Create() => _viewModel = new InspectViewModel(_platform);

    [TestMethod]
    public async Task Base64Value_IsDescribedWithoutTheKey()
    {
        using EncryptionKey key = EncryptionKey.Generate();
        _viewModel.Base64Input = Convert.ToBase64String(new CryptoManager(key).EncryptValue(42));

        await _viewModel.InspectBase64Command.ExecuteAsync(null);

        Assert.IsTrue(_viewModel.HasResult);
        Assert.Contains("typed value", _viewModel.KindDescription);
        Assert.AreEqual("1", _viewModel.FormatVersion);
        Assert.Contains("39", _viewModel.EncryptedSize);
        Assert.Contains("4", _viewModel.OriginalSize);
    }

    [TestMethod]
    public async Task EncryptedFile_IsDescribed()
    {
        using var directory = new TempDirectory();
        string path = directory.PathOf("save.aesc");
        using (EncryptionKey key = EncryptionKey.Generate())
        using (FileStream output = File.Create(path))
        {
            new CryptoManager(key).Encrypt(new MemoryStream(Data.Pattern(150_000)), output);
        }

        _platform.OpenFiles.Enqueue(path);
        await _viewModel.InspectFileCommand.ExecuteAsync(null);

        Assert.IsTrue(_viewModel.HasResult);
        Assert.Contains("stream or file", _viewModel.KindDescription);
        Assert.IsTrue(_viewModel.Chunks.StartsWith('3'), _viewModel.Chunks);
    }

    [TestMethod]
    [DataRow("aGVsbG8gd29ybGQ=", "This isn't AESCryptoManager data (format version 1).")]
    [DataRow("%%%", "That isn't valid Base64.")]
    public async Task OtherInput_IsExplained(string input, string expectedMessage)
    {
        _viewModel.Base64Input = input;

        await _viewModel.InspectBase64Command.ExecuteAsync(null);

        Assert.IsFalse(_viewModel.HasResult);
        Assert.AreEqual(expectedMessage, _viewModel.Status);
    }
}

[TestClass]
public sealed class EncryptedFileNamesTests
{
    [TestMethod]
    public void Suggestions_FollowTheExtension()
    {
        Assert.AreEqual(@"C:\s\save.json.aesc", EncryptedFileNames.SuggestForEncryption(@"C:\s\save.json", _ => false));
        Assert.AreEqual(@"C:\s\save.json", EncryptedFileNames.SuggestForDecryption(@"C:\s\save.json.aesc", _ => false));
        Assert.AreEqual(@"C:\s\SAVE", EncryptedFileNames.SuggestForDecryption(@"C:\s\SAVE.AESC", _ => false));
        Assert.AreEqual(@"C:\s
otes.txt.decrypted", EncryptedFileNames.SuggestForDecryption(@"C:\s
otes.txt", _ => false));
    }

    [TestMethod]
    public void Suggestions_SkipNamesThatAlreadyExist_AndKeepTheExtensionLast()
    {
        var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\s\photo.jpeg", @"C:\s\photo (decrypted).jpeg", @"C:\s\photo.jpeg.aesc", @"C:\s\photo (2).jpeg.aesc",
        };

        Assert.AreEqual(@"C:\s\photo (decrypted 2).jpeg", EncryptedFileNames.SuggestForDecryption(@"C:\s\photo.jpeg.aesc", existing.Contains));
        Assert.AreEqual(@"C:\s\photo (3).jpeg.aesc", EncryptedFileNames.SuggestForEncryption(@"C:\s\photo.jpeg", existing.Contains));
    }
}

/// <summary>Starts the real WinUI app (a window opens briefly) and checks it comes up and closes cleanly.</summary>
[TestClass]
public sealed class AppLaunchTests
{
    [TestMethod]
    public async Task TheApp_StartsAndShowsItsWindow()
    {
        string app = AppPath();
        Assert.IsTrue(File.Exists(app), $"Build the app first: {app}");

        using Process process = Process.Start(new ProcessStartInfo(app) { UseShellExecute = false })!;
        try
        {
            var stopwatch = Stopwatch.StartNew();
            while (process.MainWindowHandle == IntPtr.Zero && !process.HasExited && stopwatch.Elapsed < TimeSpan.FromSeconds(60))
            {
                await Task.Delay(200);
                process.Refresh();
            }

            Assert.IsFalse(process.HasExited, $"The app exited early with code {(process.HasExited ? process.ExitCode : 0)}.");
            Assert.AreNotEqual(IntPtr.Zero, process.MainWindowHandle, "No window appeared within 60 seconds.");
            Assert.AreEqual("AESCryptoManager", process.MainWindowTitle);

            process.CloseMainWindow();
            Assert.IsTrue(process.WaitForExit(15_000), "The app didn't close when asked.");
            Assert.AreEqual(0, process.ExitCode);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
            }
        }
    }

    // SignPath Foundation only signs files whose metadata names the project, with one version per release.
    [TestMethod]
    public void TheAppsOwnFiles_CarryTheProductMetadata()
    {
        string folder = Path.GetDirectoryName(AppPath())!;
        string[] files = ["AESCryptoManager.App.exe", "AESCryptoManager.App.dll", "AESCryptoManager.App.Core.dll", "AESCryptoManager.dll"];

        FileVersionInfo[] infos = files.Select(file => FileVersionInfo.GetVersionInfo(Path.Combine(folder, file))).ToArray();

        foreach (FileVersionInfo info in infos)
        {
            Assert.AreEqual("AESCryptoManager", info.ProductName, info.FileName);
            Assert.AreEqual("Jose Luis Guerra Infante", info.CompanyName, info.FileName);
        }

        Assert.AreEqual(1, infos.Select(info => info.ProductVersion).Distinct().Count(), "All files share one product version.");
    }

    private static string AppPath() =>
        Path.Combine(
            Metadata("ArtifactsPath"), "bin", "AESCryptoManager.App",
            $"{Metadata("Configuration").ToLowerInvariant()}_{Metadata("AppRuntimeIdentifier")}",
            "AESCryptoManager.App.exe");

    private static string Metadata(string key) =>
        typeof(AppLaunchTests).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().Single(a => a.Key == key).Value!;
}
