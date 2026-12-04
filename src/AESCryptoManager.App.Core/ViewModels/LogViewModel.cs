using System.Collections.ObjectModel;
using System.Globalization;
using AESCryptoManager.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>Log page: an encrypted notes file built on AppendLines / ReadAllLines; plaintext never touches the disk.</summary>
public sealed partial class LogViewModel : PageViewModel
{
    private readonly KeySession _keys;
    private readonly IFileDialogService _files;
    private readonly Func<DateTime> _now;

    public LogViewModel(KeySession keys, MemoryBufferViewModel memoryBuffer, IFileDialogService files, string defaultLogPath, Func<DateTime>? now = null)
    {
        _keys = keys;
        MemoryBuffer = memoryBuffer;
        _files = files;
        _now = now ?? (() => DateTime.Now);
        LogFilePath = defaultLogPath;
        NewEntry = string.Empty;
    }

    /// <summary>The memory buffer shared by the Files, Batch and Log pages.</summary>
    public MemoryBufferViewModel MemoryBuffer { get; }

    /// <summary>Progress of adding to or reading a big log.</summary>
    public TransferProgress Progress { get; } = new();

    /// <summary>The default log location: %LOCALAPPDATA%\AESCryptoManager\notes.aesc.</summary>
    public static string DefaultLogPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AESCryptoManager", "notes" + EncryptedFileNames.Extension);

    [ObservableProperty]
    public partial string LogFilePath { get; set; }

    [ObservableProperty]
    public partial string NewEntry { get; set; }

    public ObservableCollection<string> Entries { get; } = [];

    [RelayCommand]
    private Task AddAsync() => RunAsync(async cancellationToken =>
    {
        string path = RequirePath(LogFilePath, "a log file");
        string text = NewEntry.ReplaceLineEndings(" ").Trim();
        if (text.Length == 0)
        {
            throw new InputException("Write something to add first.");
        }

        string line = $"{_now().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)}  {text}";
        long existingSize = File.Exists(path) ? new FileInfo(path).Length : 0;
        StreamingOptions options = MemoryBuffer.CreateOptions();
        await Progress.TrackAsync(existingSize, options, () => _keys.UseAsync(
            crypto => crypto.AppendLinesAsync(path, [line], Progress.Reporter(), cancellationToken), options));
        NewEntry = string.Empty;
        await ReloadAsync(path, cancellationToken);
        return $"Added. The log has {Entries.Count} entr{(Entries.Count == 1 ? "y" : "ies")}.";
    });

    [RelayCommand]
    private Task LoadAsync() => RunAsync(async cancellationToken =>
    {
        string path = RequirePath(LogFilePath, "a log file");
        if (!File.Exists(path))
        {
            Entries.Clear();
            return "No log there yet: add an entry to create it.";
        }

        await ReloadAsync(path, cancellationToken);
        return $"Loaded {Entries.Count} entr{(Entries.Count == 1 ? "y" : "ies")}.";
    });

    [RelayCommand]
    private async Task OpenLogAsync()
    {
        if (await _files.PickOpenFileAsync() is { } path)
        {
            LogFilePath = path;
            await LoadAsync();
        }
    }

    private async Task ReloadAsync(string path, CancellationToken cancellationToken)
    {
        string[] lines = [];
        StreamingOptions options = MemoryBuffer.CreateOptions();
        await Progress.TrackAsync(new FileInfo(path).Length, options, async () => lines = await _keys.UseAsync(
            crypto => crypto.ReadAllLinesAsync(path, Progress.Reporter(), cancellationToken), options));
        Entries.Clear();
        foreach (string line in lines)
        {
            Entries.Add(line);
        }
    }
}
