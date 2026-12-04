using System.Security.Cryptography;

namespace AESCryptoManager.Tests;

internal static class Expect
{
    /// <summary>Every decryption failure must be a CryptographicException with exactly this message.</summary>
    internal const string DecryptionFailedMessage = "The data could not be decrypted.";

    internal static void DecryptionFailure(Action action)
    {
        CryptographicException exception = Assert.ThrowsExactly<CryptographicException>(action);
        Assert.AreEqual(DecryptionFailedMessage, exception.Message);
    }

    internal static async Task DecryptionFailureAsync(Func<Task> action)
    {
        CryptographicException exception = await Assert.ThrowsExactlyAsync<CryptographicException>(action);
        Assert.AreEqual(DecryptionFailedMessage, exception.Message);
    }
}

internal static class Data
{
    /// <summary>Deterministic, non-repeating-looking test data of the given length.</summary>
    internal static byte[] Pattern(int length, int seed = 0)
    {
        var data = new byte[length];
        for (int i = 0; i < length; i++)
        {
            data[i] = (byte)((i * 31) + (i >> 8) + seed);
        }

        return data;
    }

    internal static byte[] FlipBit(byte[] data, int index, byte mask = 0x01)
    {
        byte[] copy = (byte[])data.Clone();
        copy[index] ^= mask;
        return copy;
    }
}

/// <summary>A unique folder under the system temp folder, deleted on dispose. Tests write only here.</summary>
internal sealed class TempDirectory : IDisposable
{
    internal TempDirectory()
    {
        Root = Path.Combine(Path.GetTempPath(), "AESCryptoManager.Tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Root);
    }

    internal string Root { get; }

    internal string PathOf(params string[] parts) => Path.Combine([Root, .. parts]);

    public void Dispose()
    {
        try
        {
            Directory.Delete(Root, recursive: true);
        }
        catch (IOException)
        {
            // Leave it for the OS temp cleanup rather than fail the test run.
        }
    }
}

/// <summary>A read-only stream that returns at most a few bytes per read, to exercise partial reads.</summary>
internal sealed class TrickleStream(Stream inner, int maxBytesPerRead) : Stream
{
    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        inner.Read(buffer, offset, Math.Min(count, maxBytesPerRead));

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
