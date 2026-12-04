using System.Buffers.Binary;
using System.Security.Cryptography;
using AESCryptoManager.Internal;

namespace AESCryptoManager;

// Typed values: each is stored as a 1-byte type marker plus a fixed little-endian encoding (see ValueTag),
// so decrypting with the wrong Decrypt* method fails like any other decryption failure.
// Each result is 35 bytes plus the value's size (an int encrypts to 39 bytes): to encrypt many values,
// serialize them together (JSON, for example) and use EncryptString or Encrypt instead.
public sealed partial class CryptoManager
{
    /// <summary>Encrypts an <see cref="int"/>.</summary>
    /// <param name="value">The value to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted value; decrypt it with <see cref="DecryptInt32"/>.</returns>
    public byte[] EncryptValue(int value, ReadOnlySpan<byte> associatedData = default)
    {
        Span<byte> payload = stackalloc byte[1 + sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(payload.Slice(1), value);
        return SealValue(ValueTag.Int32, payload, associatedData);
    }

    /// <summary>Encrypts a <see cref="long"/>.</summary>
    /// <param name="value">The value to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted value; decrypt it with <see cref="DecryptInt64"/>.</returns>
    public byte[] EncryptValue(long value, ReadOnlySpan<byte> associatedData = default)
    {
        Span<byte> payload = stackalloc byte[1 + sizeof(long)];
        BinaryPrimitives.WriteInt64LittleEndian(payload.Slice(1), value);
        return SealValue(ValueTag.Int64, payload, associatedData);
    }

    /// <summary>Encrypts a <see cref="double"/>, bit for bit (NaN payloads and -0.0 included). A float argument is widened to double.</summary>
    /// <param name="value">The value to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted value; decrypt it with <see cref="DecryptDouble"/>.</returns>
    public byte[] EncryptValue(double value, ReadOnlySpan<byte> associatedData = default)
    {
        Span<byte> payload = stackalloc byte[1 + sizeof(double)];
        BinaryPrimitives.WriteInt64LittleEndian(payload.Slice(1), BitConverter.DoubleToInt64Bits(value));
        return SealValue(ValueTag.Double, payload, associatedData);
    }

    /// <summary>Encrypts a <see cref="decimal"/>, including its scale (1.20m stays 1.20m).</summary>
    /// <param name="value">The value to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted value; decrypt it with <see cref="DecryptDecimal"/>.</returns>
    public byte[] EncryptValue(decimal value, ReadOnlySpan<byte> associatedData = default)
    {
        int[] bits = decimal.GetBits(value);
        Span<byte> payload = stackalloc byte[1 + (4 * sizeof(int))];
        for (int i = 0; i < 4; i++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(payload.Slice(1 + (i * sizeof(int))), bits[i]);
        }

        Array.Clear(bits, 0, bits.Length);
        return SealValue(ValueTag.Decimal, payload, associatedData);
    }

    /// <summary>Encrypts a <see cref="bool"/>.</summary>
    /// <param name="value">The value to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted value; decrypt it with <see cref="DecryptBoolean"/>.</returns>
    public byte[] EncryptValue(bool value, ReadOnlySpan<byte> associatedData = default)
    {
        Span<byte> payload = stackalloc byte[2];
        payload[1] = value ? (byte)1 : (byte)0;
        return SealValue(ValueTag.Boolean, payload, associatedData);
    }

    /// <summary>Encrypts a <see cref="char"/> (one UTF-16 code unit).</summary>
    /// <param name="value">The value to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted value; decrypt it with <see cref="DecryptChar"/>.</returns>
    public byte[] EncryptValue(char value, ReadOnlySpan<byte> associatedData = default)
    {
        Span<byte> payload = stackalloc byte[1 + sizeof(char)];
        BinaryPrimitives.WriteUInt16LittleEndian(payload.Slice(1), value);
        return SealValue(ValueTag.Char, payload, associatedData);
    }

    /// <summary>Encrypts a <see cref="byte"/>.</summary>
    /// <param name="value">The value to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted value; decrypt it with <see cref="DecryptByte"/>.</returns>
    public byte[] EncryptValue(byte value, ReadOnlySpan<byte> associatedData = default)
    {
        Span<byte> payload = stackalloc byte[2];
        payload[1] = value;
        return SealValue(ValueTag.Byte, payload, associatedData);
    }

    /// <summary>
    /// Encrypts a <see cref="DateTime"/> as its <see cref="DateTime.Ticks"/> and <see cref="DateTime.Kind"/>.
    /// It decrypts to an equal DateTime with the same Kind; no time-zone conversion is applied.
    /// </summary>
    /// <param name="value">The value to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted value; decrypt it with <see cref="DecryptDateTime"/>.</returns>
    public byte[] EncryptValue(DateTime value, ReadOnlySpan<byte> associatedData = default)
    {
        Span<byte> payload = stackalloc byte[1 + sizeof(long) + 1];
        BinaryPrimitives.WriteInt64LittleEndian(payload.Slice(1), value.Ticks);
        payload[1 + sizeof(long)] = (byte)value.Kind;
        return SealValue(ValueTag.DateTime, payload, associatedData);
    }

    /// <summary>
    /// Encrypts a byte array as a typed value. Unlike <see cref="Encrypt(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>,
    /// the result can only be decrypted with <see cref="DecryptByteArray"/>.
    /// </summary>
    /// <param name="value">The value to encrypt.</param>
    /// <param name="associatedData">Optional context the result is bound to; decryption needs the same bytes.</param>
    /// <returns>The encrypted value; decrypt it with <see cref="DecryptByteArray"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="value"/> is null.</exception>
    public byte[] EncryptValue(byte[] value, ReadOnlySpan<byte> associatedData = default)
    {
        Guard.NotNull(value, nameof(value));
        var payload = new byte[1 + value.Length];
        value.CopyTo(payload, 1);
        return SealValue(ValueTag.ByteArray, payload, associatedData);
    }

    /// <summary>Decrypts an <see cref="int"/> produced by <see cref="EncryptValue(int, ReadOnlySpan{byte})"/>.</summary>
    /// <param name="sealedData">The encrypted value.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original value.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted, or holds a different type.</exception>
    public int DecryptInt32(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] payload = OpenValue(sealedData, associatedData, ValueTag.Int32, sizeof(int));
        try
        {
            return BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(1));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Decrypts a <see cref="long"/> produced by <see cref="EncryptValue(long, ReadOnlySpan{byte})"/>.</summary>
    /// <param name="sealedData">The encrypted value.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original value.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted, or holds a different type.</exception>
    public long DecryptInt64(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] payload = OpenValue(sealedData, associatedData, ValueTag.Int64, sizeof(long));
        try
        {
            return BinaryPrimitives.ReadInt64LittleEndian(payload.AsSpan(1));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Decrypts a <see cref="double"/> produced by <see cref="EncryptValue(double, ReadOnlySpan{byte})"/>.</summary>
    /// <param name="sealedData">The encrypted value.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original value, bit for bit.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted, or holds a different type.</exception>
    public double DecryptDouble(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] payload = OpenValue(sealedData, associatedData, ValueTag.Double, sizeof(double));
        try
        {
            return BitConverter.Int64BitsToDouble(BinaryPrimitives.ReadInt64LittleEndian(payload.AsSpan(1)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Decrypts a <see cref="decimal"/> produced by <see cref="EncryptValue(decimal, ReadOnlySpan{byte})"/>.</summary>
    /// <param name="sealedData">The encrypted value.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original value, including its scale.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted, or holds a different type.</exception>
    public decimal DecryptDecimal(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] payload = OpenValue(sealedData, associatedData, ValueTag.Decimal, 4 * sizeof(int));
        var bits = new int[4];
        try
        {
            for (int i = 0; i < 4; i++)
            {
                bits[i] = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(1 + (i * sizeof(int))));
            }

            return new decimal(bits);
        }
        catch (ArgumentException)
        {
            throw Errors.DecryptionFailed();
        }
        finally
        {
            Array.Clear(bits, 0, bits.Length);
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Decrypts a <see cref="bool"/> produced by <see cref="EncryptValue(bool, ReadOnlySpan{byte})"/>.</summary>
    /// <param name="sealedData">The encrypted value.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original value.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted, or holds a different type.</exception>
    public bool DecryptBoolean(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] payload = OpenValue(sealedData, associatedData, ValueTag.Boolean, 1);
        try
        {
            return payload[1] switch
            {
                0 => false,
                1 => true,
                _ => throw Errors.DecryptionFailed(),
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Decrypts a <see cref="char"/> produced by <see cref="EncryptValue(char, ReadOnlySpan{byte})"/>.</summary>
    /// <param name="sealedData">The encrypted value.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original value.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted, or holds a different type.</exception>
    public char DecryptChar(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] payload = OpenValue(sealedData, associatedData, ValueTag.Char, sizeof(char));
        try
        {
            return (char)BinaryPrimitives.ReadUInt16LittleEndian(payload.AsSpan(1));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Decrypts a <see cref="byte"/> produced by <see cref="EncryptValue(byte, ReadOnlySpan{byte})"/>.</summary>
    /// <param name="sealedData">The encrypted value.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original value.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted, or holds a different type.</exception>
    public byte DecryptByte(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] payload = OpenValue(sealedData, associatedData, ValueTag.Byte, 1);
        try
        {
            return payload[1];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Decrypts a <see cref="DateTime"/> produced by <see cref="EncryptValue(DateTime, ReadOnlySpan{byte})"/>.</summary>
    /// <param name="sealedData">The encrypted value.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original value, with the same Ticks and Kind.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted, or holds a different type.</exception>
    public DateTime DecryptDateTime(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] payload = OpenValue(sealedData, associatedData, ValueTag.DateTime, sizeof(long) + 1);
        try
        {
            long ticks = BinaryPrimitives.ReadInt64LittleEndian(payload.AsSpan(1));
            byte kind = payload[1 + sizeof(long)];
            if (ticks < DateTime.MinValue.Ticks || ticks > DateTime.MaxValue.Ticks || kind > (byte)DateTimeKind.Local)
            {
                throw Errors.DecryptionFailed();
            }

            return new DateTime(ticks, (DateTimeKind)kind);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Decrypts a byte array produced by <see cref="EncryptValue(byte[], ReadOnlySpan{byte})"/>.</summary>
    /// <param name="sealedData">The encrypted value.</param>
    /// <param name="associatedData">The same associated data used to encrypt, if any.</param>
    /// <returns>The original bytes.</returns>
    /// <exception cref="CryptographicException">The data could not be decrypted, or holds a different type.</exception>
    public byte[] DecryptByteArray(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData = default)
    {
        byte[] payload = OpenValue(sealedData, associatedData, ValueTag.ByteArray, valueLength: -1);
        try
        {
            return payload.AsSpan(1).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private byte[] SealValue(ValueTag tag, Span<byte> payload, ReadOnlySpan<byte> associatedData)
    {
        payload[0] = (byte)tag;
        try
        {
            return MessageFormat.Seal(_key.Bytes, PayloadKind.Value, payload, associatedData, _random);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Opens a value payload and checks its type marker and length (-1: any length).</summary>
    private byte[] OpenValue(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData, ValueTag expected, int valueLength)
    {
        byte[] payload = MessageFormat.Open(_key.Bytes, PayloadKind.Value, sealedData, associatedData);
        bool wellFormed = payload.Length >= 1
            && payload[0] == (byte)expected
            && (valueLength < 0 || payload.Length == 1 + valueLength);
        if (!wellFormed)
        {
            CryptographicOperations.ZeroMemory(payload);
            throw Errors.DecryptionFailed();
        }

        return payload;
    }
}
