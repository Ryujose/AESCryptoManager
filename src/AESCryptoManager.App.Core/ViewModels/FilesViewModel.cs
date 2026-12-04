using AESCryptoManager.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>
/// Files page: encrypt or decrypt one file, asynchronously and cancellable. Encryption and decryption
/// have separate inputs, so one can never act on the other's files by accident.
/// </summary>
public sealed partial class FilesViewModel : PageViewModel
{
    private readonly KeySession _keys;
    private readonly IFileDialogService _files;
    private readonly IDialogService _dialogs;

    public FilesViewModel(KeySession keys, MemoryBufferViewModel memoryBuffer, IFileDialogService files, IDialogService dialogs)
    {
        _keys = keys;
        MemoryBuffer = memoryBuffer;
        _files = files;
        _dialogs = dialogs;
        EncryptSourcePath = string.Empty;
        EncryptDestinationPath = string.Empty;
        DecryptSourcePath = string.Empty;
        DecryptDestinationPath = string.Empty;
    }

    /// <summary>The memory buffer shared by the Files, Batch and Log pages.</summary>
    public MemoryBufferViewModel MemoryBuffer { get; }

    /// <summary>Progress of the running encryption or decryption.</summary>
    public TransferProgress Progress { get; } = new();

    /// <summary>The file to encrypt.</summary>
    [ObservableProperty]
    public partial string EncryptSourcePath { get; set; }

    /// <summary>Where to save the encrypted file.</summary>
    [ObservableProperty]
    public partial string EncryptDestinationPath { get; set; }

    /// <summary>The encrypted file to decrypt.</summary>
    [ObservableProperty]
    public partial string DecryptSourcePath { get; set; }

    /// <summary>Where to save the decrypted file.</summary>
    [ObservableProperty]
    public partial string DecryptDestinationPath { get; set; }

    [RelayCommand]
    private async Task PickEncryptSourceAsync()
    {
        if (await _files.PickOpenFileAsync() is { } path)
        {
            EncryptSourcePath = path;
            EncryptDestinationPath = EncryptedFileNames.SuggestForEncryption(path, File.Exists);
        }
    }

    [RelayCommand]
    private async Task PickEncryptDestinationAsync()
    {
        string suggestion = EncryptDestinationPath.Length > 0 ? EncryptDestinationPath
            : EncryptSourcePath.Length > 0 ? EncryptedFileNames.SuggestForEncryption(EncryptSourcePath, File.Exists)
            : "encrypted" + EncryptedFileNames.Extension;
        if (await _files.PickSaveFileAsync(Path.GetFileName(suggestion)) is { } path)
        {
            EncryptDestinationPath = path;
        }
    }

    [RelayCommand]
    private async Task PickDecryptSourceAsync()
    {
        if (await _files.PickOpenFileAsync() is { } path)
        {
            DecryptSourcePath = path;
            DecryptDestinationPath = EncryptedFileNames.SuggestForDecryption(path, File.Exists);
        }
    }

    [RelayCommand]
    private async Task PickDecryptDestinationAsync()
    {
        string suggestion = DecryptDestinationPath.Length > 0 ? DecryptDestinationPath
            : DecryptSourcePath.Length > 0 ? EncryptedFileNames.SuggestForDecryption(DecryptSourcePath, File.Exists)
            : "decrypted";
        if (await _files.PickSaveFileAsync(Path.GetFileName(suggestion)) is { } path)
        {
            DecryptDestinationPath = path;
        }
    }

    [RelayCommand]
    private Task EncryptAsync() => RunAsync(async cancellationToken =>
    {
        string source = RequireExistingFile(EncryptSourcePath, "a file to encrypt");
        string destination = RequirePath(EncryptDestinationPath, "where to save the encrypted file");
        if (!await ConfirmReplaceAsync(source, destination))
        {
            return "Nothing was changed.";
        }

        StreamingOptions options = MemoryBuffer.CreateOptions();
        await Progress.TrackAsync(new FileInfo(source).Length, options, () => _keys.UseAsync(
            crypto => crypto.EncryptFileAsync(source, destination, Progress.Reporter(), cancellationToken), options));
        return $"Encrypted to {Path.GetFileName(destination)} with key \"{_keys.ActiveKeyName}\".";
    });

    [RelayCommand]
    private Task DecryptAsync() => RunAsync(async cancellationToken =>
    {
        string source = RequireExistingFile(DecryptSourcePath, "an encrypted file");
        RequireEncryptedFile(source);
        string destination = RequirePath(DecryptDestinationPath, "where to save the decrypted file");
        if (!await ConfirmReplaceAsync(source, destination))
        {
            return "Nothing was changed.";
        }

        StreamingOptions options = MemoryBuffer.CreateOptions();
        await Progress.TrackAsync(new FileInfo(source).Length, options, () => _keys.UseAsync(
            crypto => crypto.DecryptFileAsync(source, destination, Progress.Reporter(), cancellationToken), options));
        return $"Decrypted to {Path.GetFileName(destination)}.";
    });

    private static string RequireExistingFile(string path, string whatToChoose)
    {
        string file = RequirePath(path, whatToChoose);
        return File.Exists(file) ? file : throw new InputException($"{Path.GetFileName(file)} doesn't exist.");
    }

    /// <summary>
    /// Explains a wrong choice instead of the generic decryption error. It reads only the file's
    /// structure (like the Inspect page), never its contents.
    /// </summary>
    private static void RequireEncryptedFile(string path)
    {
        EncryptedDataInfo? info;
        using (FileStream stream = File.OpenRead(path))
        {
            EncryptedDataInfo.TryRead(stream, out info);
        }

        string name = Path.GetFileName(path);
        switch (info?.Kind)
        {
            case null:
                throw new InputException($"{name} isn't an encrypted file. Choose a file made by \"Encrypt a file\" (usually ending in {EncryptedFileNames.Extension}).");
            case EncryptedDataKind.Message:
                throw new InputException($"{name} holds encrypted text, not a file: decrypt it on the Text page.");
            case EncryptedDataKind.Value:
                throw new InputException($"{name} holds an encrypted value, not a file: decrypt it on the Values page.");
        }
    }

    /// <summary>True if <paramref name="destination"/> is free, or the user agrees to replace it.</summary>
    private async Task<bool> ConfirmReplaceAsync(string source, string destination)
    {
        if (string.Equals(Path.GetFullPath(source), Path.GetFullPath(destination), StringComparison.OrdinalIgnoreCase))
        {
            throw new InputException("Save the result under a different name than the file itself.");
        }

        return !File.Exists(destination)
            || await _dialogs.ConfirmAsync("Replace file?", $"{Path.GetFileName(destination)} already exists. Replace it?", "Replace");
    }
}
