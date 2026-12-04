using System.Diagnostics.CodeAnalysis;
using AESCryptoManager.App.Services;

[assembly: Parallelize(Scope = ExecutionScope.MethodLevel)]

namespace AESCryptoManager.App.Tests;

/// <summary>A key store in memory, so view-model tests never touch the registry.</summary>
internal sealed class InMemoryKeyStore : IKeyStore
{
    private readonly Dictionary<string, byte[]> _keys = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<string> GetNames() => _keys.Keys.Order(StringComparer.OrdinalIgnoreCase).ToArray();

    public EncryptionKey GetOrCreate(string name)
    {
        if (TryGet(name, out EncryptionKey? existing))
        {
            return existing;
        }

        EncryptionKey created = EncryptionKey.Generate();
        Save(name, created);
        return created;
    }

    public bool TryGet(string name, [NotNullWhen(true)] out EncryptionKey? key)
    {
        key = _keys.TryGetValue(name, out byte[]? bytes) ? EncryptionKey.FromBytes(bytes) : null;
        return key is not null;
    }

    public void Save(string name, EncryptionKey key)
    {
        var bytes = new byte[EncryptionKey.SizeInBytes];
        key.CopyTo(bytes);
        _keys[name] = bytes;
    }

    public bool Delete(string name) => _keys.Remove(name);

    public byte[] RawKey(string name) => _keys[name];
}

/// <summary>Preferences in memory, so view-model tests never touch the registry.</summary>
internal sealed class InMemorySettingsStore : ISettingsStore
{
    public Dictionary<string, string> Values { get; } = new(StringComparer.Ordinal);

    public string? Get(string name) => Values.GetValueOrDefault(name);

    public void Set(string name, string value) => Values[name] = value;
}

/// <summary>Scripted pickers, a recording clipboard and confirmation dialogs with a preset answer.</summary>
internal sealed class FakePlatform : IFileDialogService, IClipboardService, IDialogService
{
    public Queue<string?> OpenFiles { get; } = new();

    public Queue<string?> SaveFiles { get; } = new();

    public Queue<string?> Folders { get; } = new();

    public bool ConfirmAnswer { get; set; } = true;

    public List<string> ConfirmTitles { get; } = [];

    public string? ClipboardText { get; private set; }

    public bool ClipboardWasSensitive { get; private set; }

    public Task<string?> PickOpenFileAsync() => Task.FromResult(OpenFiles.Count > 0 ? OpenFiles.Dequeue() : null);

    public Task<string?> PickSaveFileAsync(string suggestedFileName) => Task.FromResult(SaveFiles.Count > 0 ? SaveFiles.Dequeue() : null);

    public Task<string?> PickFolderAsync() => Task.FromResult(Folders.Count > 0 ? Folders.Dequeue() : null);

    public void SetText(string text, bool isSensitive = false)
    {
        ClipboardText = text;
        ClipboardWasSensitive = isSensitive;
    }

    public Task<bool> ConfirmAsync(string title, string message, string confirmButtonText)
    {
        ConfirmTitles.Add(title);
        return Task.FromResult(ConfirmAnswer);
    }
}
