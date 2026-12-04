namespace AESCryptoManager.Internal;

internal static class FileOperations
{
    private const int BufferSize = 4096;

    internal static string ResolvePath(string? path, string parameterName) =>
        Path.GetFullPath(Guard.NotNullOrEmpty(path, parameterName));

    internal static (string Source, string Destination) ResolvePair(string? sourcePath, string? destinationPath)
    {
        string source = ResolvePath(sourcePath, nameof(sourcePath));
        string destination = ResolvePath(destinationPath, nameof(destinationPath));
        if (string.Equals(source, destination, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The source and destination must be different files.", nameof(destinationPath));
        }

        return (source, destination);
    }

    internal static FileStream OpenRead(string path, bool useAsync = false) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize,
            useAsync ? FileOptions.Asynchronous | FileOptions.SequentialScan : FileOptions.SequentialScan);

    /// <summary>
    /// Writes to a temporary file next to <paramref name="destinationPath"/> and moves it into place
    /// only if <paramref name="write"/> succeeds, so a failure never leaves a partial or corrupted
    /// destination behind. Creates the destination folder if needed. Only ever touches those two files.
    /// </summary>
    internal static void WriteAtomically(string destinationPath, Action<Stream> write)
    {
        string temporaryPath = CreateTemporaryPath(destinationPath);
        try
        {
            using (var stream = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, BufferSize))
            {
                write(stream);
            }

            MoveReplacing(temporaryPath, destinationPath);
        }
        catch
        {
            TryDelete(temporaryPath);
            throw;
        }
    }

    internal static async Task WriteAtomicallyAsync(string destinationPath, Func<Stream, Task> write)
    {
        string temporaryPath = CreateTemporaryPath(destinationPath);
        try
        {
            var stream = new FileStream(
                temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, BufferSize, FileOptions.Asynchronous);
            try
            {
                await write(stream).ConfigureAwait(false);
            }
            finally
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }

            MoveReplacing(temporaryPath, destinationPath);
        }
        catch
        {
            TryDelete(temporaryPath);
            throw;
        }
    }

    private static string CreateTemporaryPath(string destinationPath)
    {
        string directory = Path.GetDirectoryName(destinationPath)
            ?? throw new ArgumentException("The destination must be a file path.", nameof(destinationPath));
        Directory.CreateDirectory(directory);
        return Path.Combine(directory, $".{Path.GetFileName(destinationPath)}.{Guid.NewGuid():N}.tmp");
    }

    private static void MoveReplacing(string source, string destination)
    {
#if NET
        File.Move(source, destination, overwrite: true);
#else
        if (File.Exists(destination))
        {
            File.Replace(source, destination, destinationBackupFileName: null);
        }
        else
        {
            File.Move(source, destination);
        }
#endif
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
            // Best effort: the original failure is the one worth reporting.
        }
        catch (UnauthorizedAccessException)
        {
            // Best effort: the original failure is the one worth reporting.
        }
    }
}
