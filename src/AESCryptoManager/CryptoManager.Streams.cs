using System.Security.Cryptography;
using AESCryptoManager.Internal;

namespace AESCryptoManager;

// Streams and files of any size, processed in 64 KiB chunks with bounded memory (StreamingOptions.BufferSize at a time).
// Each stream gets its own key (derived from the manager's key and a random salt), so tampering,
// truncation, reordered chunks and chunks taken from other streams are all detected.
// The async methods can report progress: the bytes of the source processed so far, about once per MiB and once
// at the end, from whichever thread is doing the work.
public sealed partial class CryptoManager
{
    /// <summary>Encrypts everything read from <paramref name="source"/> into <paramref name="destination"/>.</summary>
    /// <param name="source">The plaintext, read from its current position to the end.</param>
    /// <param name="destination">Receives the encrypted data; flushed but not closed.</param>
    /// <exception cref="ArgumentNullException">A stream is null.</exception>
    public void Encrypt(Stream source, Stream destination)
    {
        Guard.NotNull(source, nameof(source));
        Guard.NotNull(destination, nameof(destination));

        using var writer = new EncryptingWriter(_key, destination, _random, Options);
        writer.CopyFrom(source);
        writer.Complete();
        destination.Flush();
    }

    /// <summary>Encrypts everything read from <paramref name="source"/> into <paramref name="destination"/>.</summary>
    /// <param name="source">The plaintext, read from its current position to the end.</param>
    /// <param name="destination">Receives the encrypted data; flushed but not closed.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns>A task that completes when everything is encrypted.</returns>
    /// <exception cref="ArgumentNullException">A stream is null.</exception>
    public Task EncryptAsync(Stream source, Stream destination, CancellationToken cancellationToken = default) =>
        EncryptAsync(source, destination, progress: null, cancellationToken);

    /// <summary>Encrypts everything read from <paramref name="source"/> into <paramref name="destination"/>, reporting progress.</summary>
    /// <param name="source">The plaintext, read from its current position to the end.</param>
    /// <param name="destination">Receives the encrypted data; flushed but not closed.</param>
    /// <param name="progress">
    /// Receives the bytes of <paramref name="source"/> encrypted and written so far, about once per MiB and once at
    /// the end; null for none.
    /// </param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns>A task that completes when everything is encrypted.</returns>
    /// <exception cref="ArgumentNullException">A stream is null.</exception>
    public async Task EncryptAsync(Stream source, Stream destination, IProgress<long>? progress, CancellationToken cancellationToken = default)
    {
        Guard.NotNull(source, nameof(source));
        Guard.NotNull(destination, nameof(destination));

        ProgressThrottle? throttle = ProgressThrottle.For(progress);
        using var writer = new EncryptingWriter(_key, destination, _random, Options, throttle);
        await writer.CopyFromAsync(source, cancellationToken).ConfigureAwait(false);
        await writer.CompleteAsync(cancellationToken).ConfigureAwait(false);
        await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
        throttle?.Complete(writer.PlaintextWritten);
    }

    /// <summary>Decrypts a stream produced by <see cref="Encrypt(Stream, Stream)"/> or <see cref="EncryptFile"/>.</summary>
    /// <param name="source">The encrypted data, read from its current position to the end.</param>
    /// <param name="destination">Receives the plaintext; flushed but not closed.</param>
    /// <remarks>
    /// Each 64 KiB chunk is verified before it is written, but a failure (for example a truncated
    /// stream) can only be detected after earlier chunks were written: if this throws, discard
    /// whatever reached <paramref name="destination"/>. <see cref="DecryptFile"/> does that for you.
    /// </remarks>
    /// <exception cref="ArgumentNullException">A stream is null.</exception>
    /// <exception cref="CryptographicException">The data could not be decrypted.</exception>
    public void Decrypt(Stream source, Stream destination)
    {
        Guard.NotNull(source, nameof(source));
        Guard.NotNull(destination, nameof(destination));

        using var reader = new DecryptingReader(_key, source, Options);
        while (reader.ReadChunk() is { } plaintext)
        {
            destination.Write(plaintext.Span);
        }

        destination.Flush();
    }

    /// <summary>Decrypts a stream produced by <see cref="EncryptAsync(Stream, Stream, CancellationToken)"/> or <see cref="EncryptFileAsync(string, string, CancellationToken)"/>.</summary>
    /// <param name="source">The encrypted data, read from its current position to the end.</param>
    /// <param name="destination">Receives the plaintext; flushed but not closed.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns>A task that completes when everything is decrypted.</returns>
    /// <remarks>If this throws, discard whatever reached <paramref name="destination"/> (see <see cref="Decrypt(Stream, Stream)"/>).</remarks>
    /// <exception cref="ArgumentNullException">A stream is null.</exception>
    /// <exception cref="CryptographicException">The data could not be decrypted.</exception>
    public Task DecryptAsync(Stream source, Stream destination, CancellationToken cancellationToken = default) =>
        DecryptAsync(source, destination, progress: null, cancellationToken);

    /// <summary>Decrypts a stream produced by <see cref="EncryptAsync(Stream, Stream, CancellationToken)"/>, reporting progress.</summary>
    /// <param name="source">The encrypted data, read from its current position to the end.</param>
    /// <param name="destination">Receives the plaintext; flushed but not closed.</param>
    /// <param name="progress">
    /// Receives the bytes of <paramref name="source"/> (the encrypted data) verified, decrypted and written so far,
    /// about once per MiB and once at the end; null for none.
    /// </param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns>A task that completes when everything is decrypted.</returns>
    /// <remarks>If this throws, discard whatever reached <paramref name="destination"/> (see <see cref="Decrypt(Stream, Stream)"/>).</remarks>
    /// <exception cref="ArgumentNullException">A stream is null.</exception>
    /// <exception cref="CryptographicException">The data could not be decrypted.</exception>
    public async Task DecryptAsync(Stream source, Stream destination, IProgress<long>? progress, CancellationToken cancellationToken = default)
    {
        Guard.NotNull(source, nameof(source));
        Guard.NotNull(destination, nameof(destination));

        ProgressThrottle? throttle = ProgressThrottle.For(progress);
        using var reader = new DecryptingReader(_key, source, Options);
        while (await reader.ReadChunkAsync(cancellationToken).ConfigureAwait(false) is { } plaintext)
        {
            await destination.WriteAsync(plaintext, cancellationToken).ConfigureAwait(false);
            throttle?.Update(reader.BytesConsumed);
        }

        await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
        throttle?.Complete(reader.BytesConsumed);
    }

    /// <summary>
    /// Encrypts a file. The destination is written to a temporary file first and replaced only on
    /// success; its folder is created if needed. The source file is left untouched.
    /// </summary>
    /// <param name="sourcePath">The plaintext file.</param>
    /// <param name="destinationPath">The encrypted file to create or replace.</param>
    /// <exception cref="ArgumentException">A path is null or empty, or both paths name the same file.</exception>
    public void EncryptFile(string sourcePath, string destinationPath)
    {
        (string source, string destination) = FileOperations.ResolvePair(sourcePath, destinationPath);
        using FileStream input = FileOperations.OpenRead(source);
        FileOperations.WriteAtomically(destination, output => Encrypt(input, output));
    }

    /// <summary>Encrypts a file; see <see cref="EncryptFile"/>.</summary>
    /// <param name="sourcePath">The plaintext file.</param>
    /// <param name="destinationPath">The encrypted file to create or replace.</param>
    /// <param name="cancellationToken">Cancels the operation; the destination is then left as it was.</param>
    /// <returns>A task that completes when the file is encrypted.</returns>
    /// <exception cref="ArgumentException">A path is null or empty, or both paths name the same file.</exception>
    public Task EncryptFileAsync(string sourcePath, string destinationPath, CancellationToken cancellationToken = default) =>
        EncryptFileAsync(sourcePath, destinationPath, progress: null, cancellationToken);

    /// <summary>Encrypts a file, reporting progress; see <see cref="EncryptFile"/>.</summary>
    /// <param name="sourcePath">The plaintext file.</param>
    /// <param name="destinationPath">The encrypted file to create or replace.</param>
    /// <param name="progress">
    /// Receives the bytes of the source file encrypted and written so far, about once per MiB and once at the end
    /// (then the file's size); null for none.
    /// </param>
    /// <param name="cancellationToken">Cancels the operation; the destination is then left as it was.</param>
    /// <returns>A task that completes when the file is encrypted.</returns>
    /// <exception cref="ArgumentException">A path is null or empty, or both paths name the same file.</exception>
    public async Task EncryptFileAsync(string sourcePath, string destinationPath, IProgress<long>? progress, CancellationToken cancellationToken = default)
    {
        (string source, string destination) = FileOperations.ResolvePair(sourcePath, destinationPath);
        using FileStream input = FileOperations.OpenRead(source, useAsync: true);
        await FileOperations.WriteAtomicallyAsync(destination, output => EncryptAsync(input, output, progress, cancellationToken))
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Decrypts a file. Nothing is written unless the whole file verifies: on failure the destination
    /// is left as it was (or not created). The source file is left untouched.
    /// </summary>
    /// <param name="sourcePath">The encrypted file.</param>
    /// <param name="destinationPath">The plaintext file to create or replace.</param>
    /// <exception cref="ArgumentException">A path is null or empty, or both paths name the same file.</exception>
    /// <exception cref="CryptographicException">The data could not be decrypted.</exception>
    public void DecryptFile(string sourcePath, string destinationPath)
    {
        (string source, string destination) = FileOperations.ResolvePair(sourcePath, destinationPath);
        using FileStream input = FileOperations.OpenRead(source);
        FileOperations.WriteAtomically(destination, output => Decrypt(input, output));
    }

    /// <summary>Decrypts a file; see <see cref="DecryptFile"/>.</summary>
    /// <param name="sourcePath">The encrypted file.</param>
    /// <param name="destinationPath">The plaintext file to create or replace.</param>
    /// <param name="cancellationToken">Cancels the operation; the destination is then left as it was.</param>
    /// <returns>A task that completes when the file is decrypted.</returns>
    /// <exception cref="ArgumentException">A path is null or empty, or both paths name the same file.</exception>
    /// <exception cref="CryptographicException">The data could not be decrypted.</exception>
    public Task DecryptFileAsync(string sourcePath, string destinationPath, CancellationToken cancellationToken = default) =>
        DecryptFileAsync(sourcePath, destinationPath, progress: null, cancellationToken);

    /// <summary>Decrypts a file, reporting progress; see <see cref="DecryptFile"/>.</summary>
    /// <param name="sourcePath">The encrypted file.</param>
    /// <param name="destinationPath">The plaintext file to create or replace.</param>
    /// <param name="progress">
    /// Receives the bytes of the encrypted file verified, decrypted and written so far, about once per MiB and once
    /// at the end (then the file's size); null for none.
    /// </param>
    /// <param name="cancellationToken">Cancels the operation; the destination is then left as it was.</param>
    /// <returns>A task that completes when the file is decrypted.</returns>
    /// <exception cref="ArgumentException">A path is null or empty, or both paths name the same file.</exception>
    /// <exception cref="CryptographicException">The data could not be decrypted.</exception>
    public async Task DecryptFileAsync(string sourcePath, string destinationPath, IProgress<long>? progress, CancellationToken cancellationToken = default)
    {
        (string source, string destination) = FileOperations.ResolvePair(sourcePath, destinationPath);
        using FileStream input = FileOperations.OpenRead(source, useAsync: true);
        await FileOperations.WriteAtomicallyAsync(destination, output => DecryptAsync(input, output, progress, cancellationToken))
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Appends lines to an encrypted text file, creating it if it doesn't exist. Each line is written
    /// as UTF-8 followed by <see cref="Environment.NewLine"/>, like <see cref="File.AppendAllLines(string, IEnumerable{string})"/>.
    /// </summary>
    /// <remarks>
    /// The existing content is decrypted in memory, chunk by chunk, and re-encrypted with the new
    /// lines into a temporary file that then replaces the original: plaintext never touches the disk,
    /// and on failure (for example a wrong key) the original file is left as it was. Not safe for
    /// several writers appending to the same file at once.
    /// </remarks>
    /// <param name="encryptedFilePath">The encrypted text file.</param>
    /// <param name="lines">The lines to append; a null line is written as an empty line.</param>
    /// <exception cref="ArgumentException">The path is null or empty, or a line contains an unpaired surrogate.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="lines"/> is null.</exception>
    /// <exception cref="CryptographicException">The existing file could not be decrypted.</exception>
    public void AppendLines(string encryptedFilePath, IEnumerable<string> lines)
    {
        string path = FileOperations.ResolvePath(encryptedFilePath, nameof(encryptedFilePath));
        using SensitiveBuffer newText = EncodeLines(Guard.NotNull(lines, nameof(lines)));

        FileOperations.WriteAtomically(path, output =>
        {
            using var writer = new EncryptingWriter(_key, output, _random, Options);
            if (File.Exists(path))
            {
                using FileStream existing = FileOperations.OpenRead(path);
                using var reader = new DecryptingReader(_key, existing, Options);
                while (reader.ReadChunk() is { } plaintext)
                {
                    writer.Write(plaintext.Span);
                }
            }

            writer.Write(newText.Span);
            writer.Complete();
        });
    }

    /// <summary>Appends lines to an encrypted text file; see <see cref="AppendLines"/>.</summary>
    /// <param name="encryptedFilePath">The encrypted text file.</param>
    /// <param name="lines">The lines to append; a null line is written as an empty line.</param>
    /// <param name="cancellationToken">Cancels the operation; the file is then left as it was.</param>
    /// <returns>A task that completes when the lines are appended.</returns>
    /// <exception cref="ArgumentException">The path is null or empty, or a line contains an unpaired surrogate.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="lines"/> is null.</exception>
    /// <exception cref="CryptographicException">The existing file could not be decrypted.</exception>
    public Task AppendLinesAsync(string encryptedFilePath, IEnumerable<string> lines, CancellationToken cancellationToken = default) =>
        AppendLinesAsync(encryptedFilePath, lines, progress: null, cancellationToken);

    /// <summary>Appends lines to an encrypted text file, reporting progress; see <see cref="AppendLines"/>.</summary>
    /// <param name="encryptedFilePath">The encrypted text file.</param>
    /// <param name="lines">The lines to append; a null line is written as an empty line.</param>
    /// <param name="progress">
    /// Receives the bytes of the existing file decrypted and re-encrypted so far, about once per MiB and once at the
    /// end (then the existing file's size, or 0 for a new file); null for none.
    /// </param>
    /// <param name="cancellationToken">Cancels the operation; the file is then left as it was.</param>
    /// <returns>A task that completes when the lines are appended.</returns>
    /// <exception cref="ArgumentException">The path is null or empty, or a line contains an unpaired surrogate.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="lines"/> is null.</exception>
    /// <exception cref="CryptographicException">The existing file could not be decrypted.</exception>
    public async Task AppendLinesAsync(string encryptedFilePath, IEnumerable<string> lines, IProgress<long>? progress, CancellationToken cancellationToken = default)
    {
        string path = FileOperations.ResolvePath(encryptedFilePath, nameof(encryptedFilePath));
        using SensitiveBuffer newText = EncodeLines(Guard.NotNull(lines, nameof(lines)));
        ProgressThrottle? throttle = ProgressThrottle.For(progress);

        await FileOperations.WriteAtomicallyAsync(path, async output =>
        {
            long existingBytes = 0;
            using var writer = new EncryptingWriter(_key, output, _random, Options);
            if (File.Exists(path))
            {
                using FileStream existing = FileOperations.OpenRead(path, useAsync: true);
                using var reader = new DecryptingReader(_key, existing, Options);
                while (await reader.ReadChunkAsync(cancellationToken).ConfigureAwait(false) is { } plaintext)
                {
                    await writer.WriteAsync(plaintext, cancellationToken).ConfigureAwait(false);
                    throttle?.Update(reader.BytesConsumed);
                }

                existingBytes = reader.BytesConsumed;
            }

            await writer.WriteAsync(newText.Memory, cancellationToken).ConfigureAwait(false);
            await writer.CompleteAsync(cancellationToken).ConfigureAwait(false);
            throttle?.Complete(existingBytes);
        }).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads every line of an encrypted text file written with <see cref="AppendLines"/> (or any
    /// UTF-8 text file encrypted with <see cref="EncryptFile"/>), decrypting in memory only.
    /// Lines are split like <see cref="File.ReadAllLines(string)"/>.
    /// </summary>
    /// <param name="encryptedFilePath">The encrypted text file.</param>
    /// <returns>The lines.</returns>
    /// <exception cref="ArgumentException">The path is null or empty.</exception>
    /// <exception cref="CryptographicException">The file could not be decrypted, or isn't valid UTF-8.</exception>
    public string[] ReadAllLines(string encryptedFilePath)
    {
        string path = FileOperations.ResolvePath(encryptedFilePath, nameof(encryptedFilePath));
        using FileStream input = FileOperations.OpenRead(path);
        using var reader = new DecryptingReader(_key, input, Options);
        using var plaintext = new SensitiveBuffer();
        while (reader.ReadChunk() is { } chunk)
        {
            plaintext.Append(chunk.Span);
        }

        return SplitLines(DecodeUtf8(plaintext.Span));
    }

    /// <summary>Reads every line of an encrypted text file; see <see cref="ReadAllLines"/>.</summary>
    /// <param name="encryptedFilePath">The encrypted text file.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns>The lines.</returns>
    /// <exception cref="ArgumentException">The path is null or empty.</exception>
    /// <exception cref="CryptographicException">The file could not be decrypted, or isn't valid UTF-8.</exception>
    public Task<string[]> ReadAllLinesAsync(string encryptedFilePath, CancellationToken cancellationToken = default) =>
        ReadAllLinesAsync(encryptedFilePath, progress: null, cancellationToken);

    /// <summary>Reads every line of an encrypted text file, reporting progress; see <see cref="ReadAllLines"/>.</summary>
    /// <param name="encryptedFilePath">The encrypted text file.</param>
    /// <param name="progress">
    /// Receives the bytes of the file decrypted so far, about once per MiB and once at the end (then the file's size);
    /// null for none.
    /// </param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns>The lines.</returns>
    /// <exception cref="ArgumentException">The path is null or empty.</exception>
    /// <exception cref="CryptographicException">The file could not be decrypted, or isn't valid UTF-8.</exception>
    public async Task<string[]> ReadAllLinesAsync(string encryptedFilePath, IProgress<long>? progress, CancellationToken cancellationToken = default)
    {
        string path = FileOperations.ResolvePath(encryptedFilePath, nameof(encryptedFilePath));
        ProgressThrottle? throttle = ProgressThrottle.For(progress);
        using FileStream input = FileOperations.OpenRead(path, useAsync: true);
        using var reader = new DecryptingReader(_key, input, Options);
        using var plaintext = new SensitiveBuffer();
        while (await reader.ReadChunkAsync(cancellationToken).ConfigureAwait(false) is { } chunk)
        {
            plaintext.Append(chunk.Span);
            throttle?.Update(reader.BytesConsumed);
        }

        string[] lines = SplitLines(DecodeUtf8(plaintext.Span));
        throttle?.Complete(reader.BytesConsumed);
        return lines;
    }

    private static SensitiveBuffer EncodeLines(IEnumerable<string> lines)
    {
        var buffer = new SensitiveBuffer();
        try
        {
            byte[] newLine = StrictUtf8.GetBytes(Environment.NewLine);
            foreach (string? line in lines)
            {
                if (!string.IsNullOrEmpty(line))
                {
                    byte[] utf8 = EncodeUtf8(line, nameof(lines));
                    buffer.Append(utf8);
                    CryptographicOperations.ZeroMemory(utf8);
                }

                buffer.Append(newLine);
            }

            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    private static string[] SplitLines(string text)
    {
        var lines = new List<string>();
        using var reader = new StringReader(text);
        while (reader.ReadLine() is { } line)
        {
            lines.Add(line);
        }

        return lines.ToArray();
    }
}
