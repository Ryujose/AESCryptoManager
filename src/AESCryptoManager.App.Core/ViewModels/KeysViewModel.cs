using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Security.Cryptography;
using AESCryptoManager.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>Keys page: named keys in the Windows key store, which one is in use, and Base64 import/export.</summary>
public sealed partial class KeysViewModel : PageViewModel
{
    private readonly KeySession _keys;
    private readonly IClipboardService _clipboard;
    private readonly IDialogService _dialogs;

    public KeysViewModel(KeySession keys, IClipboardService clipboard, IDialogService dialogs)
    {
        _keys = keys;
        _clipboard = clipboard;
        _dialogs = dialogs;
        NewKeyName = string.Empty;
        ImportText = string.Empty;
        _keys.PropertyChanged += OnKeySessionChanged;
        LoadKeyNames();
    }

    public ObservableCollection<string> KeyNames { get; } = [];

    public bool HasKeys => KeyNames.Count > 0;

    public bool HasNoKeys => KeyNames.Count == 0;

    public string ActiveKeyName => _keys.ActiveKeyName;

    [ObservableProperty]
    public partial string? SelectedKeyName { get; set; }

    /// <summary>The name for a new or imported key.</summary>
    [ObservableProperty]
    public partial string NewKeyName { get; set; }

    /// <summary>A key to import, as Base64 (44 characters).</summary>
    [ObservableProperty]
    public partial string ImportText { get; set; }

    [RelayCommand]
    private Task CreateAsync() => RunAsync(() =>
    {
        string name = RequireNewName();
        if (Exists(name))
        {
            throw new InputException($"There's already a key named \"{name}\".");
        }

        _keys.Store.GetOrCreate(name).Dispose();
        LoadKeyNames(select: name);
        NewKeyName = string.Empty;
        return Task.FromResult($"Created key \"{name}\".");
    });

    [RelayCommand]
    private Task UseSelectedAsync() => RunAsync(() =>
    {
        string name = RequireSelection();
        _keys.ActiveKeyName = name;
        return Task.FromResult($"Now encrypting and decrypting with key \"{name}\".");
    });

    [RelayCommand]
    private Task DeleteAsync() => RunAsync(async () =>
    {
        string name = RequireSelection();
        if (!await _dialogs.ConfirmAsync(
                "Delete key?",
                $"Anything encrypted with \"{name}\" can never be decrypted again, unless you exported the key. Delete it?",
                "Delete"))
        {
            return "Nothing was changed.";
        }

        _keys.Store.Delete(name);
        if (string.Equals(_keys.ActiveKeyName, name, StringComparison.OrdinalIgnoreCase))
        {
            _keys.ActiveKeyName = KeySession.DefaultKeyName;
        }

        LoadKeyNames();
        return $"Deleted key \"{name}\".";
    });

    [RelayCommand]
    private Task ExportAsync() => RunAsync(async () =>
    {
        string name = RequireSelection();
        if (!await _dialogs.ConfirmAsync(
                "Export key?",
                $"This copies key \"{name}\" to the clipboard as Base64. Anyone who gets it can decrypt your data. Paste it only where it's needed, then clear the clipboard.",
                "Copy key"))
        {
            return "Nothing was copied.";
        }

        if (!_keys.Store.TryGet(name, out EncryptionKey? key))
        {
            throw new InputException($"Key \"{name}\" no longer exists.");
        }

        var keyBytes = new byte[EncryptionKey.SizeInBytes];
        try
        {
            using (key)
            {
                key.CopyTo(keyBytes);
            }

            _clipboard.SetText(Convert.ToBase64String(keyBytes), isSensitive: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }

        return $"Copied key \"{name}\" to the clipboard (kept out of clipboard history).";
    });

    [RelayCommand]
    private Task ImportAsync() => RunAsync(async () =>
    {
        string name = RequireNewName();
        byte[] keyBytes = DecodeBase64(ImportText);
        try
        {
            if (keyBytes.Length != EncryptionKey.SizeInBytes)
            {
                throw new InputException("A key is exactly 32 bytes: 44 Base64 characters ending in \"=\".");
            }

            if (Exists(name) && !await _dialogs.ConfirmAsync(
                    "Replace key?",
                    $"There's already a key named \"{name}\". Anything encrypted with it can't be decrypted after it's replaced. Replace it?",
                    "Replace"))
            {
                return "Nothing was changed.";
            }

            using (EncryptionKey key = EncryptionKey.FromBytes(keyBytes))
            {
                _keys.Store.Save(name, key);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }

        ImportText = string.Empty;
        NewKeyName = string.Empty;
        LoadKeyNames(select: name);
        return $"Imported key \"{name}\".";
    });

    private void LoadKeyNames(string? select = null)
    {
        KeyNames.Clear();
        foreach (string name in _keys.Store.GetNames())
        {
            KeyNames.Add(name);
        }

        OnPropertyChanged(nameof(HasKeys));
        OnPropertyChanged(nameof(HasNoKeys));
        SelectedKeyName = select ?? KeyNames.FirstOrDefault(name => string.Equals(name, _keys.ActiveKeyName, StringComparison.OrdinalIgnoreCase));
    }

    private bool Exists(string name) => _keys.Store.GetNames().Contains(name, StringComparer.OrdinalIgnoreCase);

    private string RequireNewName() =>
        string.IsNullOrWhiteSpace(NewKeyName) ? throw new InputException("Enter a name for the key first.") : NewKeyName.Trim();

    private string RequireSelection() =>
        SelectedKeyName ?? throw new InputException("Select a key in the list first.");

    private void OnKeySessionChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(KeySession.ActiveKeyName))
        {
            OnPropertyChanged(nameof(ActiveKeyName));
        }
    }
}
