using AESCryptoManager.App.Services;
using AESCryptoManager.App.ViewModels;
using AESCryptoManager.Tests;

namespace AESCryptoManager.App.Tests;

[TestClass]
public sealed class MemoryBufferViewModelTests
{
    private const int KB = 1024;
    private const int MB = 1024 * KB;
    private const int UnitKB = 1;
    private const int UnitMB = 2;
    private const int UnitGB = 3;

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
        StringAssert.Contains(buffer.Summary, "Uses about 2 MB of memory");

        Assert.AreEqual(MB, new MemoryBufferViewModel(_settings).BufferSize, "Remembered for the next run.");
    }

    [TestMethod]
    public void TypedSizes_UseTheUnit_AndRoundUpToWholeChunks()
    {
        var buffer = new MemoryBufferViewModel(_settings);

        buffer.UnitIndex = UnitKB;
        buffer.Amount = 100;
        Assert.AreEqual(128 * KB, buffer.BufferSize);
        Assert.AreEqual(-1, buffer.SelectedPresetIndex, "Not a preset.");
        StringAssert.Contains(buffer.Summary, "Holds 128 KB of a file in memory at a time (rounded up to whole 64 KB chunks)");

        buffer.UnitIndex = UnitMB;
        buffer.Amount = 1.5;
        Assert.AreEqual(1536 * KB, buffer.BufferSize);
        Assert.AreEqual("Memory buffer: 1536 KB", buffer.Header);
        Assert.IsFalse(buffer.Summary.Contains("rounded", StringComparison.Ordinal));

        buffer.UnitIndex = 0;
        buffer.Amount = 65536;
        Assert.AreEqual(64 * KB, buffer.BufferSize);
        Assert.AreEqual(0, buffer.SelectedPresetIndex, "Typing a preset's size selects it.");
        Assert.AreEqual("65536", _settings.Values["MemoryBufferSize"]);
    }

    [TestMethod]
    public void OutOfRangeSizes_AreExplained_AndTheLastValidSizeStays()
    {
        var buffer = new MemoryBufferViewModel(_settings);

        buffer.UnitIndex = UnitGB;
        buffer.Amount = 2;
        Assert.AreEqual("Choose a size from 64 KB to 1 GB.", buffer.ValidationMessage);
        Assert.AreEqual(16 * MB, buffer.BufferSize);

        buffer.UnitIndex = UnitKB;
        buffer.Amount = 10;
        Assert.IsTrue(buffer.HasValidationMessage);
        buffer.Amount = double.NaN; // an empty box
        Assert.IsTrue(buffer.HasValidationMessage);
        Assert.AreEqual(16 * MB, buffer.CreateOptions().BufferSize);
        Assert.IsFalse(_settings.Values.ContainsKey("MemoryBufferSize"), "Nothing invalid is saved.");

        buffer.Amount = 512;
        Assert.IsFalse(buffer.HasValidationMessage);
        Assert.AreEqual(512 * KB, buffer.BufferSize);

        buffer.UnitIndex = UnitGB;
        buffer.Amount = 1;
        Assert.AreEqual(1024 * MB, buffer.BufferSize, "1 GB is allowed.");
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
        _settings.Values["MemoryBufferPresets"] = "abc;-65536;131072;65536;99999999999;196608;131072";

        var buffer = new MemoryBufferViewModel(_settings);

        Assert.AreEqual(16 * MB, buffer.BufferSize);
        CollectionAssert.AreEqual(
            new[] { 64 * KB, 128 * KB, 192 * KB, MB, 16 * MB, 64 * MB, 256 * MB, 1024 * MB },
            buffer.Presets.Select(preset => preset.Bytes).ToArray(),
            "Only valid sizes, each once; a built-in size isn't added again.");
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
        var buffer = new MemoryBufferViewModel(_settings);
        var files = new FilesViewModel(new KeySession(new InMemoryKeyStore()), buffer, platform, platform);
        string original = directory.PathOf("video.mp4");
        File.WriteAllBytes(original, Data.Pattern(3_000_000));

        buffer.SelectedPresetIndex = 1; // 1 MB, parallel
        files.EncryptSourcePath = original;
        files.EncryptDestinationPath = original + ".aesc";
        await files.EncryptCommand.ExecuteAsync(null);
        Assert.IsFalse(files.IsError, files.Status);

        buffer.SelectedPresetIndex = 0; // 64 KB, one thread
        files.DecryptSourcePath = original + ".aesc";
        files.DecryptDestinationPath = directory.PathOf("video (decrypted).mp4");
        await files.DecryptCommand.ExecuteAsync(null);

        Assert.IsFalse(files.IsError, files.Status);
        Assert.IsTrue(File.ReadAllBytes(original).AsSpan().SequenceEqual(File.ReadAllBytes(files.DecryptDestinationPath)));
    }
}
