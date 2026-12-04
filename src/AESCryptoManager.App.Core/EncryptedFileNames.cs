namespace AESCryptoManager.App;

/// <summary>The app's naming convention for encrypted files: the original name plus ".aesc".</summary>
public static class EncryptedFileNames
{
    public const string Extension = ".aesc";

    public static bool IsEncrypted(string path) => path.EndsWith(Extension, StringComparison.OrdinalIgnoreCase);

    /// <summary>save.json → save.json.aesc</summary>
    public static string ForEncrypted(string path) => path + Extension;

    /// <summary>save.json.aesc → save.json; anything else gets ".decrypted" added.</summary>
    public static string ForDecrypted(string path) =>
        IsEncrypted(path) ? path.Substring(0, path.Length - Extension.Length) : path + ".decrypted";

    /// <summary>The likely destination for <paramref name="sourcePath"/>: decrypt .aesc files, encrypt anything else.</summary>
    public static string Suggest(string sourcePath) =>
        IsEncrypted(sourcePath) ? ForDecrypted(sourcePath) : ForEncrypted(sourcePath);
}
