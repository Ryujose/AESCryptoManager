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

    /// <summary>Progress over all the files' bytes, with the file being processed.</summary>
    public TransferProgress Progress { get; } = new();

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
        long[] sizes = files.Select(SizeOf).ToArray();
        int failures = 0;
        StreamingOptions options = MemoryBuffer.CreateOptions();
        await Progress.TrackAsync(sizes.Sum(), options, () => _keys.UseAsync(async crypto =>
        {
            long offset = 0;
            for (int i = 0; i < files.Length; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string name = Path.GetFileName(files[i]);
                string target = Path.Combine(destination, encrypt ? EncryptedFileNames.ForEncrypted(name) : EncryptedFileNames.ForDecrypted(name));
                Progress.Detail = $"File {i + 1} of {files.Length}: {name}";
                try
                {
                    if (encrypt)
                    {
                        await crypto.EncryptFileAsync(files[i], target, Progress.Reporter(offset), cancellationToken);
                    }
                    else
                    {
                        await crypto.DecryptFileAsync(files[i], target, Progress.Reporter(offset), cancellationToken);
                    }

                    Results.Add(new BatchItemResult(name, true, $"→ {Path.GetFileName(target)}"));
                }
                catch (Exception exception) when (exception is CryptographicException or IOException or UnauthorizedAccessException)
                {
                    failures++;
                    Results.Add(new BatchItemResult(name, false, exception.Message));
                }

                offset += sizes[i];
            }
        }, options));

        string verb = encrypt ? "Encrypted" : "Decrypted";
        return failures == 0
            ? $"{verb} {files.Length} file(s)."
            : $"{verb} {files.Length - failures} of {files.Length} file(s); {failures} failed (see the list).";
    });

    // A file that disappears or can't be read counts as empty here; processing it reports the real problem.
    private static long SizeOf(string path)
    {
        try
        {
            return new FileInfo(path).Length;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return 0;
        }
    }
}
