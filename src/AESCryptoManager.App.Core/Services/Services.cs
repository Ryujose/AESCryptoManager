using System.Diagnostics.CodeAnalysis;

namespace AESCryptoManager.App.Services;

/// <summary>Where the app keeps its keys. <see cref="WindowsKeyStoreAdapter"/> in the app; an in-memory fake in tests.</summary>
public interface IKeyStore
{
    IReadOnlyList<string> GetNames();

    EncryptionKey GetOrCreate(string name);

    bool TryGet(string name, [NotNullWhen(true)] out EncryptionKey? key);

    void Save(string name, EncryptionKey key);

    bool Delete(string name);
}

/// <summary>File and folder pickers. Each returns null when the user cancels.</summary>
public interface IFileDialogService
{
    Task<string?> PickOpenFileAsync();

    Task<string?> PickSaveFileAsync(string suggestedFileName);

    Task<string?> PickFolderAsync();
}

public interface IClipboardService
{
    /// <summary>Copies text. Sensitive text (an exported key) is kept out of clipboard history and cloud sync.</summary>
    void SetText(string text, bool isSensitive = false);
}

public interface IDialogService
{
    /// <summary>Asks the user to confirm an action; true if they chose <paramref name="confirmButtonText"/>.</summary>
    Task<bool> ConfirmAsync(string title, string message, string confirmButtonText);
}

/// <summary>
/// The app's preferences, such as the memory buffer size; never keys. RegistrySettingsStore in the app
/// (HKCU\Software\AESCryptoManager\App\Settings); in memory in tests.
/// </summary>
public interface ISettingsStore
{
    /// <summary>The saved value, or null if there is none.</summary>
    string? Get(string name);

    void Set(string name, string value);
}

/// <summary>The app's keys, in the current user's registry under HKCU\Software\AESCryptoManager\App, protected with DPAPI.</summary>
public sealed class WindowsKeyStoreAdapter : IKeyStore
{
    public const string RegistryPath = @"Software\AESCryptoManager\App";

    private readonly WindowsKeyStore _store = new(RegistryPath);

    public IReadOnlyList<string> GetNames() => _store.GetNames();

    public EncryptionKey GetOrCreate(string name) => _store.GetOrCreate(name);

    public bool TryGet(string name, [NotNullWhen(true)] out EncryptionKey? key) => _store.TryGet(name, out key);

    public void Save(string name, EncryptionKey key) => _store.Save(name, key);

    public bool Delete(string name) => _store.Delete(name);
}
