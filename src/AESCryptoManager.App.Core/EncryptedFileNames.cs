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

    /// <summary>
    /// Where to save <paramref name="sourcePath"/> encrypted, never a file that already exists:
    /// photo.jpeg → photo.jpeg.aesc, or photo (2).jpeg.aesc when that is taken.
    /// </summary>
    /// <param name="sourcePath">The file to encrypt.</param>
    /// <param name="exists">Whether a path is taken; the app passes File.Exists.</param>
    /// <returns>A destination path that doesn't exist yet.</returns>
    public static string SuggestForEncryption(string sourcePath, Func<string, bool> exists) =>
        FirstFree(ForEncrypted(sourcePath), exists, number => ForEncrypted(WithSuffix(sourcePath, $" ({number + 1})")));

    /// <summary>
    /// Where to save <paramref name="sourcePath"/> decrypted, never a file that already exists:
    /// photo.jpeg.aesc → photo.jpeg, or photo (decrypted).jpeg when the original is still there.
    /// The original extension stays last, so the file still opens with the right program.
    /// </summary>
    /// <param name="sourcePath">The encrypted file.</param>
    /// <param name="exists">Whether a path is taken; the app passes File.Exists.</param>
    /// <returns>A destination path that doesn't exist yet.</returns>
    public static string SuggestForDecryption(string sourcePath, Func<string, bool> exists)
    {
        string decrypted = ForDecrypted(sourcePath);
        return FirstFree(decrypted, exists, number => WithSuffix(decrypted, number == 1 ? " (decrypted)" : $" (decrypted {number})"));
    }

    private static string FirstFree(string preferred, Func<string, bool> exists, Func<int, string> alternative)
    {
        if (!exists(preferred))
        {
            return preferred;
        }

        for (int number = 1; number < 10_000; number++)
        {
            string candidate = alternative(number);
            if (!exists(candidate))
            {
                return candidate;
            }
        }

        return preferred; // Practically unreachable; the "Replace file?" confirmation still protects it.
    }

    // "C:\s\photo.jpeg" + " (2)" → "C:\s\photo (2).jpeg"
    private static string WithSuffix(string path, string suffix) =>
        Path.Combine(
            Path.GetDirectoryName(path) ?? string.Empty,
            Path.GetFileNameWithoutExtension(path) + suffix + Path.GetExtension(path));
}
