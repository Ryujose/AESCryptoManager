using System.Security;
using AESCryptoManager.App.Services;
using Microsoft.Win32;

namespace AESCryptoManager.App.Platform;

/// <summary>
/// The app's preferences as text values under HKCU\Software\AESCryptoManager\App\Settings: a subkey of the key
/// store's key, so preferences never show up as keys. Nothing secret is stored here.
/// </summary>
internal sealed class RegistrySettingsStore : ISettingsStore
{
    public const string RegistryPath = WindowsKeyStoreAdapter.RegistryPath + @"\Settings";

    public string? Get(string name)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RegistryPath, writable: false);
            return key?.GetValue(name) as string;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException)
        {
            // A preference that can't be read falls back to its default.
            return null;
        }
    }

    public void Set(string name, string value)
    {
        try
        {
            using RegistryKey key = Registry.CurrentUser.CreateSubKey(RegistryPath, writable: true);
            key.SetValue(name, value, RegistryValueKind.String);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException)
        {
            // Preferences are a convenience: failing to remember one must not break what the user is doing.
        }
    }
}
