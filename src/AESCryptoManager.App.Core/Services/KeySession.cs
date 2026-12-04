using CommunityToolkit.Mvvm.ComponentModel;

namespace AESCryptoManager.App.Services;

/// <summary>
/// The key every page encrypts with. Each operation loads the key from the store, uses it and wipes it,
/// so no key outlives an operation and switching or deleting keys can't affect one in progress.
/// </summary>
public sealed partial class KeySession : ObservableObject
{
    public const string DefaultKeyName = "default";

    public KeySession(IKeyStore store)
    {
        Store = store;
        ActiveKeyName = DefaultKeyName;
    }

    public IKeyStore Store { get; }

    /// <summary>The name of the key in use. It is created the first time something is encrypted with it.</summary>
    [ObservableProperty]
    public partial string ActiveKeyName { get; set; }

    /// <summary>Loads the active key, runs <paramref name="operation"/> with a manager for it, then wipes the key.</summary>
    /// <param name="operation">What to do with the key.</param>
    /// <param name="options">How streams and files are processed (the memory buffer); the default if null.</param>
    public T Use<T>(Func<CryptoManager, T> operation, StreamingOptions? options = null)
    {
        using EncryptionKey key = Store.GetOrCreate(ActiveKeyName);
        return operation(Create(key, options));
    }

    public async Task<T> UseAsync<T>(Func<CryptoManager, Task<T>> operation, StreamingOptions? options = null)
    {
        using EncryptionKey key = Store.GetOrCreate(ActiveKeyName);
        return await operation(Create(key, options));
    }

    public async Task UseAsync(Func<CryptoManager, Task> operation, StreamingOptions? options = null)
    {
        using EncryptionKey key = Store.GetOrCreate(ActiveKeyName);
        await operation(Create(key, options));
    }

    private static CryptoManager Create(EncryptionKey key, StreamingOptions? options) =>
        new(key, options ?? StreamingOptions.Default);
}
