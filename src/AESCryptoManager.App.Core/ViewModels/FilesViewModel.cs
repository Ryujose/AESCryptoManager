using AESCryptoManager.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>Files page: encrypt or decrypt one file, asynchronously and cancellable.</summary>
public sealed partial class FilesViewModel : PageViewModel
{
    private readonly KeySession _keys;
    private readonly IFileDialogService _files;
    private readonly IDialogService _dialogs;

    public FilesViewModel(KeySession keys, IFileDialogService files, IDialogService dialogs)
    {
        _keys = keys;
        _files = files;
        _dialogs = dialogs;
        SourcePath = string.Empty;
        DestinationPath = string.Empty;
    }

    [ObservableProperty]
    public partial string SourcePath { get; set; }

    [ObservableProperty]
    public partial string DestinationPath { get; set; }

    [RelayCommand]
    private async Task PickSourceAsync()
    {
        if (await _files.PickOpenFileAsync() is { } path)
        {
            SourcePath = path;
            DestinationPath = EncryptedFileNames.Suggest(path);
        }
    }

    [RelayCommand]
    private async Task PickDestinationAsync()
    {
        string suggestion = Path.GetFileName(DestinationPath.Length > 0 ? DestinationPath : EncryptedFileNames.Suggest(SourcePath));
        if (await _files.PickSaveFileAsync(suggestion) is { } path)
        {
            DestinationPath = path;
        }
    }

    [RelayCommand]
    private Task EncryptAsync() => RunAsync(async cancellationToken =>
    {
        (string source, string destination) = await ConfirmPathsAsync();
        if (destination.Length == 0)
        {
            return "Nothing was changed.";
        }

        await _keys.UseAsync(crypto => crypto.EncryptFileAsync(source, destination, cancellationToken));
        return $"Encrypted to {Path.GetFileName(destination)} with key \"{_keys.ActiveKeyName}\".";
    });

    [RelayCommand]
    private Task DecryptAsync() => RunAsync(async cancellationToken =>
    {
        (string source, string destination) = await ConfirmPathsAsync();
        if (destination.Length == 0)
        {
            return "Nothing was changed.";
        }

        await _keys.UseAsync(crypto => crypto.DecryptFileAsync(source, destination, cancellationToken));
        return $"Decrypted to {Path.GetFileName(destination)}.";
    });

    /// <summary>Validates both paths; returns an empty destination if the user declines replacing a file.</summary>
    private async Task<(string Source, string Destination)> ConfirmPathsAsync()
    {
        string source = RequirePath(SourcePath, "a file");
        string destination = RequirePath(DestinationPath, "where to save the result");
        if (!File.Exists(source))
        {
            throw new InputException($"{Path.GetFileName(source)} doesn't exist.");
        }

        if (File.Exists(destination)
            && !await _dialogs.ConfirmAsync("Replace file?", $"{Path.GetFileName(destination)} already exists. Replace it?", "Replace"))
        {
            return (source, string.Empty);
        }

        return (source, destination);
    }
}
