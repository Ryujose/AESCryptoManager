using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using AESCryptoManager;
using AESCryptoManager.Internal;
using AESCryptoManager.Tests;

namespace UnitySmoke;

/// <summary>
/// Checks for the netstandard2.1 build of AESCryptoManager on Unity's Mono runtime, where the
/// BouncyCastle backend and Mono's own file APIs are what actually run.
/// Each check prints "PASS name" or "FAIL name: reason".
/// </summary>
public static class Smoke
{
    private const string DecryptionFailedMessage = "The data could not be decrypted.";

    /// <summary>Runs every check and returns the number of failures.</summary>
    public static int Run(TextWriter output)
    {
        output.WriteLine($"Runtime: {RuntimeInformation.FrameworkDescription}");

        var failures = 0;
        failures += Check(output, "loaded build is netstandard2.1",
            () => LibraryInfo.TargetFramework == "netstandard2.1" ? null : $"got {LibraryInfo.TargetFramework}");
        failures += Check(output, "NIST AES-256-GCM vectors", NistVectors);
        failures += Check(output, "RFC 5869 HKDF-SHA256 vectors", HkdfVectors);
        failures += Check(output, "format v1 vectors reproduced byte for byte", FormatVectors);
        failures += Check(output, "bytes, text and typed values round-trip", RoundTrips);
        failures += Check(output, "tampering and wrong keys are detected", Tampering);
        failures += Check(output, "streams round-trip, sync and async", Streams);
        failures += Check(output, "files, AppendLines and ReadAllLines", Files);
        failures += Check(output, "3 MiB buffer on 4 threads: same bytes, round-trips", ParallelStreams);
        failures += Check(output, "256 TiB buffer: memory only for the data, progress to the end", HugeBufferAndProgress);

        output.WriteLine(failures == 0 ? "All checks passed." : $"{failures} check(s) failed.");
        return failures;
    }

    private static string? NistVectors()
    {
        foreach (GcmVector vector in TestVectors.NistEncrypt)
        {
            var ciphertext = new byte[vector.Plaintext.Length];
            var tag = new byte[AesGcmBackend.TagSize];
            AesGcmBackend.Encrypt(vector.Key, vector.Nonce, vector.Plaintext, ciphertext, tag, vector.AssociatedData);
            if (Hex.Format(ciphertext) != Hex.Format(vector.Ciphertext) || Hex.Format(tag) != Hex.Format(vector.Tag))
            {
                return $"{vector.Name}: encryption differs";
            }

            if (!DecryptsTo(vector))
            {
                return $"{vector.Name}: decryption differs";
            }
        }

        if (!DecryptsTo(TestVectors.NistDecrypt))
        {
            return $"{TestVectors.NistDecrypt.Name}: decryption differs";
        }

        foreach (GcmVector vector in TestVectors.NistRejected)
        {
            var plaintext = new byte[vector.Ciphertext.Length];
            if (AesGcmBackend.TryDecrypt(vector.Key, vector.Nonce, vector.Ciphertext, vector.Tag, plaintext, vector.AssociatedData))
            {
                return $"{vector.Name}: accepted, should be rejected";
            }
        }

        return null;
    }

    private static string? HkdfVectors()
    {
        foreach (HkdfVector vector in TestVectors.Rfc5869)
        {
            var derived = new byte[vector.Output.Length];
            AesGcmBackend.DeriveKey(vector.InputKey, vector.Salt, vector.Info, derived);
            if (Hex.Format(derived) != Hex.Format(vector.Output))
            {
                return $"{vector.Name}: output differs";
            }
        }

        return null;
    }

    private static string? FormatVectors()
    {
        using EncryptionKey key = EncryptionKey.FromBytes(TestVectors.TestKeyBytes());

        byte[] message = new CryptoManager(key, new DeterministicRandom().Fill).Encrypt(
            Encoding.UTF8.GetBytes(TestVectors.FormatMessagePlaintext),
            Encoding.UTF8.GetBytes(TestVectors.FormatMessageAssociatedData));
        if (Hex.Format(message) != TestVectors.FormatMessageExpected)
        {
            return "message vector differs";
        }

        byte[] value = new CryptoManager(key, new DeterministicRandom().Fill).EncryptValue(TestVectors.FormatValue);
        if (Hex.Format(value) != TestVectors.FormatValueExpected)
        {
            return "value vector differs";
        }

        using var stream = new MemoryStream();
        new CryptoManager(key, new DeterministicRandom().Fill).Encrypt(new MemoryStream(TestVectors.FormatStreamPlaintext()), stream);
        using var sha256 = SHA256.Create();
        if (Hex.Format(sha256.ComputeHash(stream.ToArray())) != TestVectors.FormatStreamSha256)
        {
            return "stream vector differs";
        }

        // And the other direction: data produced on .NET 11 decrypts here.
        var manager = new CryptoManager(key);
        return manager.DecryptString(Hex.Parse(TestVectors.FormatMessageExpected), Encoding.UTF8.GetBytes(TestVectors.FormatMessageAssociatedData)) == TestVectors.FormatMessagePlaintext
            && manager.DecryptInt32(Hex.Parse(TestVectors.FormatValueExpected)) == TestVectors.FormatValue
            ? null
            : "vectors produced on .NET 11 don't decrypt";
    }

    private static string? RoundTrips()
    {
        using EncryptionKey key = EncryptionKey.Generate();
        var manager = new CryptoManager(key);
        byte[] bytes = Pattern(1000);
        var when = new DateTime(2026, 12, 4, 10, 30, 15, DateTimeKind.Utc);

        bool ok =
            Hex.Format(manager.Decrypt(manager.Encrypt(bytes))) == Hex.Format(bytes)
            && manager.DecryptString(manager.EncryptString("Hola, ñandú 🐉")) == "Hola, ñandú 🐉"
            && manager.DecryptInt32(manager.EncryptValue(-42)) == -42
            && manager.DecryptInt64(manager.EncryptValue(long.MaxValue)) == long.MaxValue
            && BitConverter.DoubleToInt64Bits(manager.DecryptDouble(manager.EncryptValue(Math.PI))) == BitConverter.DoubleToInt64Bits(Math.PI)
            && manager.DecryptDecimal(manager.EncryptValue(1.20m)).ToString(System.Globalization.CultureInfo.InvariantCulture) == "1.20"
            && manager.DecryptBoolean(manager.EncryptValue(true))
            && manager.DecryptChar(manager.EncryptValue('ñ')) == 'ñ'
            && manager.DecryptByte(manager.EncryptValue((byte)200)) == 200
            && manager.DecryptDateTime(manager.EncryptValue(when)) == when
            && manager.DecryptDateTime(manager.EncryptValue(when)).Kind == DateTimeKind.Utc
            && Hex.Format(manager.DecryptByteArray(manager.EncryptValue(bytes))) == Hex.Format(bytes);
        return ok ? null : "a value didn't round-trip";
    }

    private static string? Tampering()
    {
        using EncryptionKey key = EncryptionKey.Generate();
        using EncryptionKey otherKey = EncryptionKey.Generate();
        var manager = new CryptoManager(key);
        byte[] sealedData = manager.Encrypt(Pattern(100));
        byte[] tampered = (byte[])sealedData.Clone();
        tampered[40] ^= 1;

        using var stream = new MemoryStream();
        manager.Encrypt(new MemoryStream(Pattern(150_000)), stream);
        byte[] truncated = stream.ToArray().AsSpan(0, 45 + 65552).ToArray();

        if (!FailsToDecrypt(() => manager.Decrypt(tampered)))
        {
            return "a changed message was accepted";
        }

        if (!FailsToDecrypt(() => new CryptoManager(otherKey).Decrypt(sealedData)))
        {
            return "the wrong key was accepted";
        }

        if (!FailsToDecrypt(() => manager.DecryptInt64(manager.EncryptValue(5))))
        {
            return "a value of the wrong type was accepted";
        }

        return FailsToDecrypt(() => manager.Decrypt(new MemoryStream(truncated), new MemoryStream()))
            ? null
            : "a truncated stream was accepted";
    }

    private static string? Streams()
    {
        using EncryptionKey key = EncryptionKey.Generate();
        var manager = new CryptoManager(key);
        foreach (int length in new[] { 0, 65536, 150_000 })
        {
            byte[] plaintext = Pattern(length);

            using var encrypted = new MemoryStream();
            using var decrypted = new MemoryStream();
            manager.Encrypt(new MemoryStream(plaintext), encrypted);
            manager.Decrypt(new MemoryStream(encrypted.ToArray()), decrypted);
            if (Hex.Format(decrypted.ToArray()) != Hex.Format(plaintext))
            {
                return $"{length} bytes (sync) didn't round-trip";
            }

            using var encryptedAsync = new MemoryStream();
            using var decryptedAsync = new MemoryStream();
            manager.EncryptAsync(new MemoryStream(plaintext), encryptedAsync).GetAwaiter().GetResult();
            manager.DecryptAsync(new MemoryStream(encryptedAsync.ToArray()), decryptedAsync).GetAwaiter().GetResult();
            if (Hex.Format(decryptedAsync.ToArray()) != Hex.Format(plaintext))
            {
                return $"{length} bytes (async) didn't round-trip";
            }
        }

        return null;
    }

    private static string? Files()
    {
        string directory = Path.Combine(Path.GetTempPath(), "AESCryptoManager.UnitySmoke-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            using EncryptionKey key = EncryptionKey.Generate();
            using EncryptionKey otherKey = EncryptionKey.Generate();
            var manager = new CryptoManager(key);
            string source = Path.Combine(directory, "save.json");
            string encrypted = Path.Combine(directory, "save.dat");
            string decrypted = Path.Combine(directory, "save.copy.json");

            File.WriteAllBytes(source, Pattern(100_000));
            manager.EncryptFile(source, encrypted);
            manager.EncryptFile(source, encrypted); // replaces an existing file: File.Replace on Mono
            manager.DecryptFile(encrypted, decrypted);
            if (Hex.Format(File.ReadAllBytes(decrypted)) != Hex.Format(Pattern(100_000)))
            {
                return "EncryptFile/DecryptFile didn't round-trip";
            }

            string log = Path.Combine(directory, "log.dat");
            manager.AppendLines(log, new[] { "first", "second" });
            manager.AppendLinesAsync(log, new[] { "third" }).GetAwaiter().GetResult();
            if (string.Join("|", manager.ReadAllLines(log)) != "first|second|third")
            {
                return "AppendLines/ReadAllLines didn't round-trip";
            }

            string failed = Path.Combine(directory, "failed.json");
            if (!FailsToDecrypt(() => new CryptoManager(otherKey).DecryptFile(encrypted, failed)) || File.Exists(failed))
            {
                return "a failed DecryptFile left output behind";
            }

            return Directory.GetFiles(directory).Length == 4 ? null : "temporary files were left behind";
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static string? ParallelStreams()
    {
        using EncryptionKey key = EncryptionKey.FromBytes(TestVectors.TestKeyBytes());
        var options = new StreamingOptions(3 * 1024 * 1024, 4, chunksPerSegment: 16); // three 1 MiB segments

        using var stream = new MemoryStream();
        new CryptoManager(key, options, new DeterministicRandom().Fill).Encrypt(new MemoryStream(TestVectors.FormatStreamPlaintext()), stream);
        using var sha256 = SHA256.Create();
        if (Hex.Format(sha256.ComputeHash(stream.ToArray())) != TestVectors.FormatStreamSha256)
        {
            return "a parallel stream differs from the format vector";
        }

        byte[] plaintext = Pattern(3_000_000);
        using var encrypted = new MemoryStream();
        using var decrypted = new MemoryStream();
        var crypto = new CryptoManager(key, options);
        crypto.Encrypt(new MemoryStream(plaintext), encrypted);
        new CryptoManager(key).Decrypt(new MemoryStream(encrypted.ToArray()), decrypted);
        return Hex.Format(decrypted.ToArray()) == Hex.Format(plaintext) ? null : "3 MB didn't round-trip";
    }

    // A 256 TiB buffer takes memory only for the data (it would fail otherwise), and progress ends at the source size.
    private static string? HugeBufferAndProgress()
    {
        using EncryptionKey key = EncryptionKey.FromBytes(TestVectors.TestKeyBytes());
        var crypto = new CryptoManager(key, new StreamingOptions(StreamingOptions.MaximumBufferSize, 4));
        byte[] plaintext = Pattern(2_500_000);
        var reports = new List<long>();
        var progress = new ListProgress(reports);

        using var encrypted = new MemoryStream();
        crypto.EncryptAsync(new MemoryStream(plaintext), encrypted, progress).GetAwaiter().GetResult();
        if (reports.Count == 0 || reports[reports.Count - 1] != plaintext.Length)
        {
            return $"encryption progress ended at {(reports.Count == 0 ? "nothing" : reports[reports.Count - 1].ToString(CultureInfo.InvariantCulture))}";
        }

        reports.Clear();
        using var decrypted = new MemoryStream();
        new CryptoManager(key).DecryptAsync(new MemoryStream(encrypted.ToArray()), decrypted, progress).GetAwaiter().GetResult();
        if (reports.Count == 0 || reports[reports.Count - 1] != encrypted.Length)
        {
            return "decryption progress didn't end at the encrypted size";
        }

        return decrypted.ToArray().AsSpan().SequenceEqual(plaintext) ? null : "2.5 MB didn't round-trip";
    }

    private sealed class ListProgress(List<long> values) : IProgress<long>
    {
        public void Report(long value) => values.Add(value);
    }

    private static bool DecryptsTo(GcmVector vector)
    {
        var plaintext = new byte[vector.Ciphertext.Length];
        return AesGcmBackend.TryDecrypt(vector.Key, vector.Nonce, vector.Ciphertext, vector.Tag, plaintext, vector.AssociatedData)
            && Hex.Format(plaintext) == Hex.Format(vector.Plaintext);
    }

    private static bool FailsToDecrypt(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (CryptographicException exception)
        {
            return exception.Message == DecryptionFailedMessage;
        }
    }

    private static byte[] Pattern(int length)
    {
        var data = new byte[length];
        for (int i = 0; i < length; i++)
        {
            data[i] = (byte)((i * 31) + (i >> 8));
        }

        return data;
    }

    /// <summary>Runs one check; <paramref name="check"/> returns null on success or a failure reason.</summary>
    private static int Check(TextWriter output, string name, Func<string?> check)
    {
        string? failure;
        try
        {
            failure = check();
        }
#pragma warning disable CA1031 // A smoke runner reports every failure instead of crashing on the first one.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            failure = $"{exception.GetType().Name}: {exception.Message}";
        }

        output.WriteLine(failure is null ? $"PASS {name}" : $"FAIL {name}: {failure}");
        return failure is null ? 0 : 1;
    }
}
