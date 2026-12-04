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

    public LogViewModel(KeySession keys, IFileDialogService files, string defaultLogPath, Func<DateTime>? now = null)
    {
        _keys = keys;
        _files = files;
        _now = now ?? (() => DateTime.Now);
        LogFilePath = defaultLogPath;
        NewEntry = string.Empty;
    }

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
        await _keys.UseAsync(crypto => crypto.AppendLinesAsync(path, [line], cancellationToken));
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
        string[] lines = await _keys.UseAsync(crypto => crypto.ReadAllLinesAsync(path, cancellationToken));
        Entries.Clear();
        foreach (string line in lines)
        {
            Entries.Add(line);
        }
    }
}
