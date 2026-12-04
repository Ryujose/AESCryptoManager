using AESCryptoManager.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>Text page: encrypt text into Base64 and decrypt it back.</summary>
public sealed partial class TextViewModel : PageViewModel
{
    private readonly KeySession _keys;
    private readonly IClipboardService _clipboard;

    public TextViewModel(KeySession keys, IClipboardService clipboard)
    {
        _keys = keys;
        _clipboard = clipboard;
        PlainText = string.Empty;
        EncryptedText = string.Empty;
        AssociatedData = string.Empty;
    }

    [ObservableProperty]
    public partial string PlainText { get; set; }

    /// <summary>The encrypted text, as Base64.</summary>
    [ObservableProperty]
    public partial string EncryptedText { get; set; }

    /// <summary>Optional context (UTF-8) the result is bound to; decryption needs the same value.</summary>
    [ObservableProperty]
    public partial string AssociatedData { get; set; }

    [RelayCommand]
    private Task EncryptAsync() => RunAsync(() =>
    {
        byte[] sealedData = _keys.Use(crypto => crypto.EncryptString(PlainText, Utf8(AssociatedData)));
        EncryptedText = Convert.ToBase64String(sealedData);
        return Task.FromResult($"Encrypted with key \"{_keys.ActiveKeyName}\".");
    });

    [RelayCommand]
    private Task DecryptAsync() => RunAsync(() =>
    {
        byte[] sealedData = DecodeBase64(EncryptedText);
        PlainText = _keys.Use(crypto => crypto.DecryptString(sealedData, Utf8(AssociatedData)));
        return Task.FromResult($"Decrypted with key \"{_keys.ActiveKeyName}\".");
    });

    [RelayCommand]
    private Task CopyEncryptedAsync() => RunAsync(() =>
    {
        if (EncryptedText.Length == 0)
        {
            throw new InputException("Encrypt something first.");
        }

        _clipboard.SetText(EncryptedText);
        return Task.FromResult("Copied the Base64 to the clipboard.");
    });
}
