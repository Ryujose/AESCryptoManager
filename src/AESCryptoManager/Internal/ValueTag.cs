namespace AESCryptoManager.Internal;

/// <summary>
/// First plaintext byte of a <see cref="PayloadKind.Value"/> payload: which type follows. All numbers are
/// little-endian. Part of data format v1: never renumber or reuse a tag.
/// </summary>
internal enum ValueTag : byte
{
    /// <summary>4 bytes.</summary>
    Int32 = 1,

    /// <summary>8 bytes.</summary>
    Int64 = 2,

    /// <summary>8 bytes: the IEEE 754 bits (BitConverter.DoubleToInt64Bits).</summary>
    Double = 3,

    /// <summary>16 bytes: the four ints of decimal.GetBits (lo, mid, hi, flags).</summary>
    Decimal = 4,

    /// <summary>1 byte: 0 or 1.</summary>
    Boolean = 5,

    /// <summary>2 bytes: the UTF-16 code unit.</summary>
    Char = 6,

    /// <summary>1 byte.</summary>
    Byte = 7,

    /// <summary>9 bytes: Ticks (8) and Kind (1).</summary>
    DateTime = 8,

    /// <summary>Any length: the bytes themselves.</summary>
    ByteArray = 9,
}
