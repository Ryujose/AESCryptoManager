using AESCryptoManager.App.Services;
using AESCryptoManager.App.ViewModels;
using AESCryptoManager.Tests;

namespace AESCryptoManager.App.Tests;

[TestClass]
public sealed class MemoryBufferViewModelTests
{
    private const int KB = 1024;
    private const int MB = 1024 * KB;
    private const long GB = 1024L * MB;
    private const long TB = 1024 * GB;
    private const int UnitBytes = 0;
    private const int UnitKB = 1;
    private const int UnitMB = 2;
    private const int UnitGB = 3;
    private const int UnitTB = 4;

    private readonly InMemorySettingsStore _settings = new();

    [TestMethod]
    public void StartsAt16MB_OnEveryCore_WithTheBuiltInPresets()
    {
        var buffer = new MemoryBufferViewModel(_settings, processorCount: 8);

        Assert.AreEqual(16 * MB, buffer.BufferSize);
        Assert.AreEqual(16, buffer.Amount);
        Assert.AreEqual(UnitMB, buffer.UnitIndex);
        CollectionAssert.AreEqual(
            new[] { "64 KB", "1 MB", "16 MB  (default)", "64 MB", "256 MB", "1 GB" },
            buffer.Presets.Select(preset => preset.Label).ToArray());
        Assert.AreEqual("16 MB  (default)", buffer.Presets[buffer.SelectedPresetIndex].Label);
        Assert.AreEqual("16 MB  (default)", buffer.Presets[buffer.SelectedPresetIndex].ToString(), "What screen readers announce in the list.");
        CollectionAssert.AreEqual(new[] { "Bytes", "KB", "MB", "GB", "TB" }, buffer.Units.ToArray());

        StreamingOptions options = buffer.CreateOptions();
        Assert.AreEqual(16 * MB, options.BufferSize);
        Assert.AreEqual(8, options.MaxDegreeOfParallelism);
        Assert.AreEqual(0, _settings.Values.Count, "Opening the app saves nothing.");
    }

    [TestMethod]
    public void PickingAPreset_ShowsItInTheBox_AndIsRemembered()
    {
        var buffer = new MemoryBufferViewModel(_settings, processorCount: 24);

        buffer.SelectedPresetIndex = 0;
        Assert.AreEqual(64 * KB, buffer.BufferSize);
        Assert.AreEqual(64, buffer.Amount);
        Assert.AreEqual(UnitKB, buffer.UnitIndex);
        Assert.AreEqual(1, buffer.Threads, "One chunk can't be split.");

        buffer.SelectedPresetIndex = 1;
        Assert.AreEqual(16, buffer.Threads, "1 MB is 16 chunks: 16 threads, even with 24 cores.");
        StringAssert.Contains(buffer.Summary, "Uses up to about 2 MB of memory, and never more than about twice the file.");

        Assert.AreEqual(MB, new MemoryBufferViewModel(_settings).BufferSize, "Remembered for the next run.");
    }

    [TestMethod]
    public void TypedSizes_UseTheUnit_AndRoundUpToWholeChunks()
    {
        var buffer = new MemoryBufferViewModel(_settings);

        buffer.UnitIndex = UnitKB;
        buffer.Amount = 100;
        Assert.AreEqual(128 * KB, buffer.BufferSize);
        Assert.AreEqual(128, buffer.Amount, "The box shows the size in use.");
        Assert.AreEqual(UnitKB, buffer.UnitIndex);
        Assert.AreEqual(-1, buffer.SelectedPresetIndex, "Not a preset.");
        Assert.AreEqual("Rounded up to 128 KB: the buffer holds whole 64 KB chunks.", buffer.SizeNote);

        buffer.UnitIndex = UnitMB;
        buffer.Amount = 1.5;
        Assert.AreEqual(1536 * KB, buffer.BufferSize);
        Assert.AreEqual(1.5, buffer.Amount, "A size used as typed stays as typed.");
        Assert.AreEqual("Memory buffer: 1536 KB", buffer.Header);
        Assert.IsFalse(buffer.HasSizeNote);

        buffer.UnitIndex = UnitBytes;
        buffer.Amount = 65536;
        Assert.AreEqual(64 * KB, buffer.BufferSize);
        Assert.AreEqual(0, buffer.SelectedPresetIndex, "Typing a preset's size selects it.");
        Assert.AreEqual("65536", _settings.Values["MemoryBufferSize"]);
    }

    // No limit: small sizes become one 64 KB chunk (the unit of the encrypted format), and sizes from 256 TB (the
    // most one file can hold) mean the whole file at once.
    [TestMethod]
    public void AnySize_IsUsed_RoundedUpToWholeChunks_OrTheWholeFile()
    {
        var buffer = new MemoryBufferViewModel(_settings);

        buffer.UnitIndex = UnitBytes;
        buffer.Amount = 1;
        Assert.IsFalse(buffer.HasValidationMessage);
        Assert.AreEqual(64 * KB, buffer.BufferSize);
        Assert.AreEqual(65536, buffer.Amount, "Shown in the unit the user chose.");
        Assert.AreEqual(UnitBytes, buffer.UnitIndex);
        StringAssert.StartsWith(buffer.SizeNote, "64 KB is the smallest buffer");
        StringAssert.Contains(buffer.Summary, "Holds up to 64 KB of a file in memory at a time, encrypted on 1 thread.");

        buffer.UnitIndex = UnitGB;
        buffer.Amount = 2;
        Assert.AreEqual(2 * GB, buffer.BufferSize, "Bigger than any single array.");
        Assert.AreEqual("Memory buffer: 2 GB", buffer.Header);
        Assert.AreEqual("2147483648", _settings.Values["MemoryBufferSize"]);
        Assert.AreEqual(2 * GB, buffer.CreateOptions().BufferSize);

        buffer.UnitIndex = UnitTB;
        buffer.Amount = 4;
        Assert.AreEqual(4 * TB, buffer.BufferSize);
        Assert.AreEqual("Memory buffer: 4 TB", buffer.Header);

        buffer.Amount = 1000;
        Assert.AreEqual(256 * TB, buffer.BufferSize);
        Assert.AreEqual(256, buffer.Amount);
        Assert.AreEqual(StreamingOptions.MaximumBufferSize, buffer.CreateOptions().BufferSize);
        Assert.AreEqual("256 TB is the largest buffer: it's the most one encrypted file can hold, so the whole file always fits.", buffer.SizeNote);
        Assert.IsFalse(buffer.HasValidationMessage);

        Assert.AreEqual(256 * TB, new MemoryBufferViewModel(_settings).BufferSize, "Remembered for the next run.");
    }

    // Regression: typing 1 KB quietly became 64 KB while the box still said 1 KB, and "Add to presets" stayed off with
    // no explanation. Now the box shows the 64 KB in use and a note says why nothing smaller exists.
    [TestMethod]
    public void TypingLessThan64KB_ShowsThe64KBInUse_AndSaysWhy()
    {
        var buffer = new MemoryBufferViewModel(_settings);

        buffer.UnitIndex = UnitKB;
        buffer.Amount = 1;

        Assert.AreEqual(64 * KB, buffer.BufferSize);
        Assert.AreEqual(64, buffer.Amount);
        Assert.AreEqual(UnitKB, buffer.UnitIndex);
        Assert.AreEqual("Memory buffer: 64 KB", buffer.Header);
        Assert.AreEqual("64 KB is the smallest buffer: encrypted files are made of 64 KB chunks, and each chunk must be whole in memory so it can be checked before any of it is released.", buffer.SizeNote);
        Assert.AreEqual("64 KB", buffer.Presets[buffer.SelectedPresetIndex].Label);
        Assert.IsFalse(buffer.AddPresetCommand.CanExecute(null), "64 KB is already a preset.");
        Assert.AreEqual("65536", _settings.Values["MemoryBufferSize"]);

        // A fraction of the chosen unit switches to a unit that shows it whole.
        buffer.UnitIndex = UnitMB;
        buffer.Amount = 0.001;
        Assert.AreEqual(64 * KB, buffer.BufferSize);
        Assert.AreEqual(64, buffer.Amount);
        Assert.AreEqual(UnitKB, buffer.UnitIndex);

        buffer.SelectedPresetIndex = 2; // 16 MB
        Assert.IsFalse(buffer.HasSizeNote, "Picking a size that is used as is clears the note.");
        Assert.AreEqual(16, buffer.Amount);
        Assert.AreEqual(UnitMB, buffer.UnitIndex);
    }

    [TestMethod]
    public void NoSizeAtAll_IsExplained_AndTheLastSizeStays()
    {
        var buffer = new MemoryBufferViewModel(_settings);

        foreach (double amount in new[] { double.NaN, 0, -5 }) // NaN: an empty box
        {
            buffer.Amount = amount;
            Assert.AreEqual("Type a size, for example 16 MB.", buffer.ValidationMessage);
            Assert.AreEqual(16 * MB, buffer.CreateOptions().BufferSize);
        }

        Assert.IsFalse(_settings.Values.ContainsKey("MemoryBufferSize"), "Nothing invalid is saved.");
        buffer.Amount = 512;
        Assert.IsFalse(buffer.HasValidationMessage);
    }

    [TestMethod]
    public void BuffersBeyondThisPCsMemory_AreAllowed_WithAWarning()
    {
        var buffer = new MemoryBufferViewModel(_settings, processorCount: 8, physicalMemory: 8 * GB);
        Assert.IsFalse(buffer.HasMemoryWarning);

        buffer.UnitIndex = UnitGB;
        buffer.Amount = 4;
        Assert.IsFalse(buffer.HasMemoryWarning, "Twice 4 GB fits in 8 GB.");

        buffer.Amount = 5;
        Assert.IsTrue(buffer.HasMemoryWarning);
        StringAssert.Contains(buffer.MemoryWarning, "more than this PC's 8 GB of memory");
        Assert.AreEqual(5 * GB, buffer.CreateOptions().BufferSize, "A warning, not a limit.");
        Assert.IsFalse(buffer.HasValidationMessage);

        buffer.SelectedPresetIndex = 2; // 16 MB
        Assert.IsFalse(buffer.HasMemoryWarning);
    }

    [TestMethod]
    public void CustomPresets_AreAdded_Removed_AndRemembered()
    {
        var buffer = new MemoryBufferViewModel(_settings);
        Assert.IsFalse(buffer.AddPresetCommand.CanExecute(null), "16 MB is already a preset.");
        Assert.IsFalse(buffer.RemovePresetCommand.CanExecute(null), "Built-in presets stay.");

        buffer.UnitIndex = UnitMB;
        buffer.Amount = 3;
        Assert.IsTrue(buffer.AddPresetCommand.CanExecute(null));
        buffer.AddPresetCommand.Execute(null);

        CollectionAssert.AreEqual(
            new[] { "64 KB", "1 MB", "3 MB  (yours)", "16 MB  (default)", "64 MB", "256 MB", "1 GB" },
            buffer.Presets.Select(preset => preset.Label).ToArray());
        Assert.AreEqual(2, buffer.SelectedPresetIndex);
        Assert.IsFalse(buffer.AddPresetCommand.CanExecute(null));
        Assert.IsTrue(buffer.RemovePresetCommand.CanExecute(null));

        var nextRun = new MemoryBufferViewModel(_settings);
        Assert.AreEqual(3 * MB, nextRun.BufferSize);
        Assert.AreEqual("3 MB  (yours)", nextRun.Presets[nextRun.SelectedPresetIndex].Label);

        nextRun.RemovePresetCommand.Execute(null);
        Assert.AreEqual(6, nextRun.Presets.Count);
        Assert.AreEqual(3 * MB, nextRun.BufferSize, "Removing a preset keeps the size in use.");
        Assert.AreEqual(-1, nextRun.SelectedPresetIndex);
        Assert.AreEqual(6, new MemoryBufferViewModel(_settings).Presets.Count, "The removal is remembered.");
    }

    [TestMethod]
    public void DamagedSettings_FallBackToDefaults()
    {
        _settings.Values["MemoryBufferSize"] = "100000"; // not whole chunks
        _settings.Values["MemoryBufferPresets"] = "abc;-65536;131072;65536;99999999999;196608;131072;4294967296;562949953421312";

        var buffer = new MemoryBufferViewModel(_settings);

        Assert.AreEqual(16 * MB, buffer.BufferSize);
        CollectionAssert.AreEqual(
            new[] { 64L * KB, 128 * KB, 192 * KB, MB, 16 * MB, 64 * MB, 256 * MB, GB, 4 * GB },
            buffer.Presets.Select(preset => preset.Bytes).ToArray(),
            "Only whole chunks up to 256 TB, each once; a built-in size isn't added again.");
    }

    [TestMethod]
    public void KeySession_UsesTheGivenOptions_OrTheLibraryDefault()
    {
        var session = new KeySession(new InMemoryKeyStore());
        var options = new StreamingOptions(MB, 4);

        Assert.AreSame(options, session.Use(crypto => crypto.Options, options));
        Assert.AreSame(StreamingOptions.Default, session.Use(crypto => crypto.Options));
    }

    // Any buffer size writes files that any other size reads.
    [TestMethod]
    public async Task FilesWrittenWithOneSize_DecryptWithAnother()
    {
        using var directory = new TempDirectory();
        var platform = new FakePlatform();
        var buffer = new MemoryBufferViewModel(_settings, processorCount: 8);
        var files = new FilesViewModel(new KeySession(new InMemoryKeyStore()), buffer, platform, platform);
        string original = directory.PathOf("video.mp4");
        File.WriteAllBytes(original, Data.Pattern(3_000_000));

        buffer.SelectedPresetIndex = 1; // 1 MB, parallel
        files.EncryptSourcePath = original;
        files.EncryptDestinationPath = original + ".aesc";
        await files.EncryptCommand.ExecuteAsync(null);
        Assert.IsFalse(files.IsError, files.Status);

        Assert.AreEqual(100.0, files.Progress.Percent);
        StringAssert.EndsWith(files.Progress.Text, "1 MB buffer, 8 threads", "Progress shows the buffer the operation used.");

        buffer.SelectedPresetIndex = 0; // 64 KB, one thread
        files.DecryptSourcePath = original + ".aesc";
        files.DecryptDestinationPath = directory.PathOf("video (decrypted).mp4");
        await files.DecryptCommand.ExecuteAsync(null);

        Assert.IsFalse(files.IsError, files.Status);
        Assert.IsTrue(File.ReadAllBytes(original).AsSpan().SequenceEqual(File.ReadAllBytes(files.DecryptDestinationPath)));
        StringAssert.EndsWith(files.Progress.Text, "64 KB buffer, 1 thread");

        // A buffer far bigger than the file (and than any array) holds the whole file, taking memory only for it.
        buffer.UnitIndex = UnitGB;
        buffer.Amount = 3;
        files.EncryptDestinationPath = directory.PathOf("video (2).mp4.aesc");
        await files.EncryptCommand.ExecuteAsync(null);
        Assert.IsFalse(files.IsError, files.Status);
        files.DecryptSourcePath = files.EncryptDestinationPath;
        files.DecryptDestinationPath = directory.PathOf("video (decrypted 2).mp4");
        await files.DecryptCommand.ExecuteAsync(null);
        Assert.IsFalse(files.IsError, files.Status);
        Assert.IsTrue(File.ReadAllBytes(original).AsSpan().SequenceEqual(File.ReadAllBytes(files.DecryptDestinationPath)));
        Assert.AreEqual(100.0, files.Progress.Percent);
    }
}
