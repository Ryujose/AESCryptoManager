using System.Diagnostics.CodeAnalysis;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using AESCryptoManager.Internal;
using Microsoft.Win32;

namespace AESCryptoManager;

/// <summary>
/// Stores encryption keys in the current user's registry, protected with Windows DPAPI. Only in the
/// <c>net11.0-windows</c> build of the library (MSBuild property <c>EnableWindowsKeyStore</c>).
/// </summary>
/// <remarks>
/// <para>Each key is a binary value under <c>HKEY_CURRENT_USER\&lt;registry path&gt;</c>, encrypted with
/// DPAPI for the current Windows user, so other users (and other machines) can't read it. The value is
/// also bound to its name: copying it under another name makes it unreadable.</para>
/// <para>Not safe for several processes creating the same key at the same moment.</para>
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed class WindowsKeyStore
{
    private const string EntropyPrefix = "AESCryptoManager/WindowsKeyStore/v1/";
    private const string UnreadableKeyMessage = "The stored key could not be read.";

    /// <summary>Creates a store that keeps its keys under <c>HKEY_CURRENT_USER\</c><paramref name="registryPath"/>.</summary>
    /// <param name="registryPath">A path relative to HKEY_CURRENT_USER, for example <c>Software\MyGame\Keys</c>.</param>
    /// <exception cref="ArgumentException"><paramref name="registryPath"/> is null or empty.</exception>
    public WindowsKeyStore(string registryPath)
    {
        string trimmed = Guard.NotNullOrEmpty(registryPath, nameof(registryPath)).Trim('\\');
        RegistryPath = trimmed.Length > 0
            ? trimmed
            : throw new ArgumentException("The registry path cannot be empty.", nameof(registryPath));
    }

    /// <summary>The registry path, relative to HKEY_CURRENT_USER.</summary>
    public string RegistryPath { get; }

    /// <summary>Returns the key stored under <paramref name="name"/>, creating and storing a new random key if there is none.</summary>
    /// <param name="name">The key's name.</param>
    /// <returns>The stored key. Dispose it when you're done.</returns>
    /// <exception cref="ArgumentException"><paramref name="name"/> is null or empty.</exception>
    /// <exception cref="CryptographicException">A key exists under that name but can't be read; it is left as it is.</exception>
    public EncryptionKey GetOrCreate(string name)
    {
        if (TryGet(name, out EncryptionKey? existing))
        {
            return existing;
        }

        EncryptionKey created = EncryptionKey.Generate();
        try
        {
            Save(name, created);
            return created;
        }
        catch
        {
            created.Dispose();
            throw;
        }
    }

    /// <summary>Reads the key stored under <paramref name="name"/>.</summary>
    /// <param name="name">The key's name.</param>
    /// <param name="key">The stored key, or null if there is none. Dispose it when you're done.</param>
    /// <returns>True if a key was found.</returns>
    /// <exception cref="ArgumentException"><paramref name="name"/> is null or empty.</exception>
    /// <exception cref="CryptographicException">A key exists under that name but can't be read.</exception>
    public bool TryGet(string name, [NotNullWhen(true)] out EncryptionKey? key)
    {
        Guard.NotNullOrEmpty(name, nameof(name));
        key = null;

        object? value;
        using (RegistryKey? registryKey = Registry.CurrentUser.OpenSubKey(RegistryPath, writable: false))
        {
            value = registryKey?.GetValue(name);
        }

        if (value is null)
        {
            return false;
        }

        if (value is not byte[] protectedBytes)
        {
            throw new CryptographicException(UnreadableKeyMessage);
        }

        byte[] keyBytes;
        try
        {
            keyBytes = ProtectedData.Unprotect(protectedBytes, Entropy(name), DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException)
        {
            throw new CryptographicException(UnreadableKeyMessage);
        }

        try
        {
            if (keyBytes.Length != EncryptionKey.SizeInBytes)
            {
                throw new CryptographicException(UnreadableKeyMessage);
            }

            key = EncryptionKey.FromBytes(keyBytes);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    /// <summary>Stores <paramref name="key"/> under <paramref name="name"/>, replacing any key already there.</summary>
    /// <param name="name">The key's name.</param>
    /// <param name="key">The key to store.</param>
    /// <exception cref="ArgumentException"><paramref name="name"/> is null or empty.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    public void Save(string name, EncryptionKey key)
    {
        Guard.NotNullOrEmpty(name, nameof(name));
        Guard.NotNull(key, nameof(key));

        var keyBytes = new byte[EncryptionKey.SizeInBytes];
        try
        {
            key.CopyTo(keyBytes);
            byte[] protectedBytes = ProtectedData.Protect(keyBytes, Entropy(name), DataProtectionScope.CurrentUser);
            using RegistryKey registryKey = Registry.CurrentUser.CreateSubKey(RegistryPath, writable: true);
            registryKey.SetValue(name, protectedBytes, RegistryValueKind.Binary);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    /// <summary>Lists the names of the stored keys, sorted alphabetically.</summary>
    /// <returns>The key names; empty if there are none.</returns>
    public IReadOnlyList<string> GetNames()
    {
        using RegistryKey? registryKey = Registry.CurrentUser.OpenSubKey(RegistryPath, writable: false);
        if (registryKey is null)
        {
            return [];
        }

        string[] names = registryKey.GetValueNames().Where(name => name.Length > 0).ToArray();
        Array.Sort(names, StringComparer.OrdinalIgnoreCase);
        return names;
    }

    /// <summary>Deletes the key stored under <paramref name="name"/>.</summary>
    /// <param name="name">The key's name.</param>
    /// <returns>True if a key was deleted; false if there was none.</returns>
    /// <exception cref="ArgumentException"><paramref name="name"/> is null or empty.</exception>
    public bool Delete(string name)
    {
        Guard.NotNullOrEmpty(name, nameof(name));
        using RegistryKey? registryKey = Registry.CurrentUser.OpenSubKey(RegistryPath, writable: true);
        if (registryKey?.GetValue(name) is null)
        {
            return false;
        }

        registryKey.DeleteValue(name, throwOnMissingValue: false);
        return true;
    }

    // Binds each protected value to its name and to this format version.
    private static byte[] Entropy(string name) => Encoding.UTF8.GetBytes(EntropyPrefix + name);
}
