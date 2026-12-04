using System.Collections.ObjectModel;
using System.Security.Cryptography;
using AESCryptoManager.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>One file's outcome in a batch.</summary>
public sealed class BatchItemResult(string fileName, bool succeeded, string message)
{
    public string FileName { get; } = fileName;

    public bool Succeeded { get; } = succeeded;

    public string Message { get; } = message;
}

/// <summary>Batch page: encrypt or decrypt every matching file in a folder into another folder.</summary>
public sealed partial class BatchViewModel : PageViewModel
{
    private readonly KeySession _keys;
    private readonly IFileDialogService _files;
    private readonly IDialogService _dialogs;

    public BatchViewModel(KeySession keys, MemoryBufferViewModel memoryBuffer, IFileDialogService files, IDialogService dialogs)
    {
        _keys = keys;
        MemoryBuffer = memoryBuffer;
        _files = files;
        _dialogs = dialogs;
        SourceFolder = string.Empty;
        DestinationFolder = string.Empty;
        SearchPattern = "*";
        IsEncryptMode = true;
    }

    /// <summary>The memory buffer shared by the Files, Batch and Log pages.</summary>
    public MemoryBufferViewModel MemoryBuffer { get; }

    [ObservableProperty]
    public partial string SourceFolder { get; set; }

    [ObservableProperty]
    public partial string DestinationFolder { get; set; }

    /// <summary>Which files to process, for example *.json. Only the folder itself, not subfolders.</summary>
    [ObservableProperty]
    public partial string SearchPattern { get; set; }

    /// <summary>True to encrypt (adds .aesc), false to decrypt (removes .aesc).</summary>
    [ObservableProperty]
    public partial bool IsEncryptMode { get; set; }

    [ObservableProperty]
    public partial double ProgressValue { get; set; }

    [ObservableProperty]
    public partial double ProgressMaximum { get; set; }

    public ObservableCollection<BatchItemResult> Results { get; } = [];

    [RelayCommand]
    private async Task PickSourceFolderAsync()
    {
        if (await _files.PickFolderAsync() is { } folder)
        {
            SourceFolder = folder;
            DestinationFolder = folder.TrimEnd(Path.DirectorySeparatorChar) + (IsEncryptMode ? "-encrypted" : "-decrypted");
        }
    }

    [RelayCommand]
    private async Task PickDestinationFolderAsync()
    {
        if (await _files.PickFolderAsync() is { } folder)
        {
            DestinationFolder = folder;
        }
    }

    [RelayCommand]
    private Task ProcessAsync() => RunAsync(async cancellationToken =>
    {
        string source = Path.GetFullPath(RequirePath(SourceFolder, "a folder to process"));
        string destination = Path.GetFullPath(RequirePath(DestinationFolder, "a destination folder"));
        if (!Directory.Exists(source))
        {
            throw new InputException("The folder to process doesn't exist.");
        }

        if (string.Equals(source.TrimEnd(Path.DirectorySeparatorChar), destination.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
        {
            throw new InputException("Choose a different destination folder: files are never changed in place.");
        }

        string pattern = string.IsNullOrWhiteSpace(SearchPattern) ? "*" : SearchPattern.Trim();
        string[] files = Directory.GetFiles(source, pattern, SearchOption.TopDirectoryOnly);
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);
        if (files.Length == 0)
        {
            throw new InputException($"No files match {pattern} in that folder.");
        }

        if (Directory.Exists(destination)
            && Directory.EnumerateFileSystemEntries(destination).Any()
            && !await _dialogs.ConfirmAsync(
                "Destination isn't empty",
                $"{Path.GetFileName(destination)} already has files. Files with the same names will be replaced. Continue?",
                "Continue"))
        {
            return "Nothing was changed.";
        }

        bool encrypt = IsEncryptMode;
        Results.Clear();
        ProgressMaximum = files.Length;
        ProgressValue = 0;
        int failures = 0;
        await _keys.UseAsync(async crypto =>
        {
            foreach (string file in files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string name = Path.GetFileName(file);
                string target = Path.Combine(destination, encrypt ? EncryptedFileNames.ForEncrypted(name) : EncryptedFileNames.ForDecrypted(name));
                try
                {
                    if (encrypt)
                    {
                        await crypto.EncryptFileAsync(file, target, cancellationToken);
                    }
                    else
                    {
                        await crypto.DecryptFileAsync(file, target, cancellationToken);
                    }

                    Results.Add(new BatchItemResult(name, true, $"→ {Path.GetFileName(target)}"));
                }
                catch (Exception exception) when (exception is CryptographicException or IOException or UnauthorizedAccessException)
                {
                    failures++;
                    Results.Add(new BatchItemResult(name, false, exception.Message));
                }

                ProgressValue++;
            }
        }, MemoryBuffer.CreateOptions());

        string verb = encrypt ? "Encrypted" : "Decrypted";
        return failures == 0
            ? $"{verb} {files.Length} file(s)."
            : $"{verb} {files.Length - failures} of {files.Length} file(s); {failures} failed (see the list).";
    });
}
