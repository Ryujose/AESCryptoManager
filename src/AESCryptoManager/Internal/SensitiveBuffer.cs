using System.Security.Cryptography;

namespace AESCryptoManager.Internal;

/// <summary>
/// A growable byte buffer for plaintext that wipes every array it lets go of (when growing and
/// when disposed), unlike MemoryStream, which leaves old copies behind for the garbage collector.
/// </summary>
internal sealed class SensitiveBuffer : IDisposable
{
    private byte[] _buffer = new byte[4096];
    private int _length;

    internal ReadOnlySpan<byte> Span => _buffer.AsSpan(0, _length);

    internal ReadOnlyMemory<byte> Memory => _buffer.AsMemory(0, _length);

    internal void Append(ReadOnlySpan<byte> data)
    {
        if (data.Length > _buffer.Length - _length)
        {
            Grow((long)_length + data.Length);
        }

        data.CopyTo(_buffer.AsSpan(_length));
        _length += data.Length;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_buffer);
        _length = 0;
    }

    private void Grow(long required)
    {
        if (required > int.MaxValue)
        {
            throw new InvalidOperationException("The data is too large to hold in memory.");
        }

        var larger = new byte[(int)Math.Min(Math.Max(required, (long)_buffer.Length * 2), int.MaxValue)];
        _buffer.AsSpan(0, _length).CopyTo(larger);
        CryptographicOperations.ZeroMemory(_buffer);
        _buffer = larger;
    }
}
