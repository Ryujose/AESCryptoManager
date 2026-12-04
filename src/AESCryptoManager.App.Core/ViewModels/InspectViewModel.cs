using System.Globalization;
using AESCryptoManager.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>Inspect page: what a piece of encrypted data is, read from its structure without the key.</summary>
public sealed partial class InspectViewModel : PageViewModel
{
    private readonly IFileDialogService _files;

    public InspectViewModel(IFileDialogService files)
    {
        _files = files;
        Base64Input = string.Empty;
        Source = string.Empty;
        KindDescription = string.Empty;
        FormatVersion = string.Empty;
        EncryptedSize = string.Empty;
        OriginalSize = string.Empty;
        Chunks = string.Empty;
    }

    [ObservableProperty]
    public partial string Base64Input { get; set; }

    [ObservableProperty]
    public partial bool HasResult { get; set; }

    [ObservableProperty]
    public partial string Source { get; set; }

    [ObservableProperty]
    public partial string KindDescription { get; set; }

    [ObservableProperty]
    public partial string FormatVersion { get; set; }

    [ObservableProperty]
    public partial string EncryptedSize { get; set; }

    [ObservableProperty]
    public partial string OriginalSize { get; set; }

    [ObservableProperty]
    public partial string Chunks { get; set; }

    [RelayCommand]
    private Task InspectBase64Async() => RunAsync(() =>
    {
        byte[] data = DecodeBase64(Base64Input);
        return Task.FromResult(Describe(EncryptedDataInfo.TryRead(data, out EncryptedDataInfo? info) ? info : null, "Pasted Base64"));
    });

    [RelayCommand]
    private async Task InspectFileAsync()
    {
        if (await _files.PickOpenFileAsync() is not { } path)
        {
            return;
        }

        await RunAsync(() =>
        {
            using FileStream stream = File.OpenRead(path);
            return Task.FromResult(Describe(EncryptedDataInfo.TryRead(stream, out EncryptedDataInfo? info) ? info : null, path));
        });
    }

    private string Describe(EncryptedDataInfo? info, string source)
    {
        HasResult = info is not null;
        if (info is null)
        {
            throw new InputException("This isn't AESCryptoManager data (format version 1).");
        }

        Source = source;
        KindDescription = info.Kind switch
        {
            EncryptedDataKind.Message => "Bytes or text (Encrypt / EncryptString)",
            EncryptedDataKind.Value => "A typed value (EncryptValue); its type is encrypted too",
            _ => "A stream or file (EncryptFile / AppendLines)",
        };
        FormatVersion = info.FormatVersion.ToString(CultureInfo.CurrentCulture);
        EncryptedSize = Bytes(info.EncryptedLength);
        OriginalSize = Bytes(info.PlaintextLength);
        Chunks = info.Kind == EncryptedDataKind.Stream
            ? string.Format(CultureInfo.CurrentCulture, "{0:N0} × 64 KiB", info.ChunkCount)
            : "—";
        return "The structure looks right. Only decrypting with the right key proves the data is intact.";
    }

    private static string Bytes(long count) => string.Format(CultureInfo.CurrentCulture, "{0:N0} bytes", count);
}
