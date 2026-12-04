using System.Globalization;
using System.Text;

// Shared by the unit tests and tools/UnitySmoke (netstandard2.1), so it uses only APIs both have.
namespace AESCryptoManager.Tests;

internal static class Hex
{
    internal static byte[] Parse(string hex)
    {
        if (hex.Length % 2 != 0)
        {
            throw new ArgumentException("A hex string needs an even number of digits.", nameof(hex));
        }

        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = byte.Parse(hex.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        }

        return bytes;
    }

    internal static string Format(ReadOnlySpan<byte> bytes)
    {
        var builder = new StringBuilder(bytes.Length * 2);
        foreach (byte b in bytes)
        {
            builder.Append(b.ToString("x2", CultureInfo.InvariantCulture));
        }

        return builder.ToString();
    }
}

internal sealed class GcmVector(string name, string key, string nonce, string plaintext, string associatedData, string ciphertext, string tag)
{
    internal string Name { get; } = name;
    internal byte[] Key => Hex.Parse(key);
    internal byte[] Nonce => Hex.Parse(nonce);
    internal byte[] Plaintext => Hex.Parse(plaintext);
    internal byte[] AssociatedData => Hex.Parse(associatedData);
    internal byte[] Ciphertext => Hex.Parse(ciphertext);
    internal byte[] Tag => Hex.Parse(tag);
}

internal sealed class HkdfVector(string name, string inputKey, string salt, string info, string output)
{
    internal string Name { get; } = name;
    internal byte[] InputKey => Hex.Parse(inputKey);
    internal byte[] Salt => Hex.Parse(salt);
    internal byte[] Info => Hex.Parse(info);
    internal byte[] Output => Hex.Parse(output);
}

/// <summary>Fills bytes 0x00, 0x01, 0x02, ... continuing across calls. Tests only: makes nonces and salts predictable.</summary>
internal sealed class DeterministicRandom
{
    private byte _next;

    internal void Fill(Span<byte> destination)
    {
        for (int i = 0; i < destination.Length; i++)
        {
            destination[i] = _next++;
        }
    }
}

internal static class TestVectors
{
    // NIST CAVP "GCM Test Vectors" (gcmtestvectors.zip, gcmEncryptExtIV256.rsp): AES-256, 96-bit IV,
    // 128-bit tag, the Count = 0 entry of each [PTlen, AADlen] section used here.
    internal static readonly GcmVector[] NistEncrypt =
    [
        new("PT0-AAD0",
            "b52c505a37d78eda5dd34f20c22540ea1b58963cf8e5bf8ffa85f9f2492505b4", "516c33929df5a3284ff463d7",
            "", "", "", "bdc1ac884d332457a1d2664f168c76f0"),
        new("PT128-AAD0",
            "31bdadd96698c204aa9ce1448ea94ae1fb4a9a0b3c9d773b51bb1822666b8f22", "0d18e06c7c725ac9e362e1ce",
            "2db5168e932556f8089a0622981d017d", "", "fa4362189661d163fcd6a56d8bf0405a", "d636ac1bbedd5cc3ee727dc2ab4a9489"),
        new("PT0-AAD128",
            "78dc4e0aaf52d935c3c01eea57428f00ca1fd475f5da86a49c8dd73d68c8e223", "d79cf22d504cc793c3fb6c8a",
            "", "b96baa8c1c75a671bfb2d08d06be5f36", "", "3e5d486aa2e30b22e040b85723a06e76"),
        new("PT128-AAD128",
            "92e11dcdaa866f5ce790fd24501f92509aacf4cb8b1339d50c9c1240935dd08b", "ac93a1a6145299bde902f21a",
            "2d71bcfa914e4ac045b2aa60955fad24", "1e0889016f67601c8ebea4943bc23ad6", "8995ae2e6df3dbf96fac7b7137bae67f", "eca5aa77d51d4a0a14d9c51e1da474ab"),
        new("PT104-AAD160",
            "69b458f2644af9020463b40ee503cdf083d693815e2659051ae0d039e606a970", "8d1da8ab5f91ccd09205944b",
            "f3e0e09224256bf21a83a5de8d", "036ad5e5494ef817a8af2f5828784a4bfedd1653", "c0a62d77e6031bfdc6b13ae217", "a794a9aaee48cd92e47761bf1baff0af"),
        new("PT408-AAD720",
            "148579a3cbca86d5520d66c0ec71ca5f7e41ba78e56dc6eebd566fed547fe691", "b08a5ea1927499c6ecbfd4e0",
            "9d0b15fdf1bd595f91f8b3abc0f7dec927dfd4799935a1795d9ce00c9b879434420fe42c275a7cd7b39d638fb81ca52b49dc41",
            "e4f963f015ffbb99ee3349bbaf7e8e8e6c2a71c230a48f9d59860a29091d2747e01a5ca572347e247d25f56ba7ae8e05cde2be3c97931292c02370208ecd097ef692687fecf2f419d3200162a6480a57dad408a0dfeb492e2c5d",
            "2097e372950a5e9383c675e89eea1c314f999159f5611344b298cda45e62843716f215f82ee663919c64002a5c198d7878fd3f",
            "adbecdb0d5c2224d804d2886ff9a5760"),
    ];

    // NIST CAVP gcmDecrypt256.rsp: a valid entry, and two entries marked FAIL that must be rejected.
    internal static readonly GcmVector NistDecrypt =
        new("DEC-PT128-AAD128",
            "54e352ea1d84bfe64a1011096111fbe7668ad2203d902a01458c3bbd85bfce14", "df7c3bca00396d0c018495d9",
            "85fc3dfad9b5a8d3258e4fc44571bd3b", "7e968d71b50c1f11fd001f3fef49d045", "426e0efc693b7be1f3018db7ddbb7e4d", "ee8257795be6a1164d7e1d2d6cac77a7");

    internal static readonly GcmVector[] NistRejected =
    [
        new("FAIL-1",
            "e5a8123f2e2e007d4e379ba114a2fb66e6613f57c72d4e4f024964053028a831", "51e43385bf533e168427e1ad",
            "", "", "", "38fe845c66e66bdd884c2aecafd280e6"),
        new("FAIL-2",
            "c5ba3bf9ada560fb0301cd4e0b8b8a46a2aff2400395a72ed5804b3c755c4e59", "de2b956e704063c000f28bbb",
            "", "", "", "04eb9b20fd4548dc71594f20073a45a2"),
    ];

    // RFC 5869 Appendix A.1 and A.2: HKDF with SHA-256.
    internal static readonly HkdfVector[] Rfc5869 =
    [
        new("A.1",
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "000102030405060708090a0b0c",
            "f0f1f2f3f4f5f6f7f8f9",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
        new("A.2",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"),
    ];

    internal static GcmVector Encrypt(string name) => NistEncrypt.Single(vector => vector.Name == name);

    internal static GcmVector Rejected(string name) => NistRejected.Single(vector => vector.Name == name);

    internal static HkdfVector Hkdf(string name) => Rfc5869.Single(vector => vector.Name == name);

    /// <summary>The test-vector key 0x40, 0x41, ... 0x5f. Tests only.</summary>
    internal static byte[] TestKeyBytes()
    {
        var key = new byte[32];
        for (int i = 0; i < key.Length; i++)
        {
            key[i] = (byte)(0x40 + i);
        }

        return key;
    }

    // Data format v1 vectors: produced by this library with the test key and DeterministicRandom.
    // Both backends (System.Security.Cryptography and BouncyCastle) must reproduce them byte for byte;
    // a change here means the data format changed.
    internal const string FormatMessagePlaintext = "AESCryptoManager format v1";
    internal const string FormatMessageAssociatedData = "slot-1";
    internal const string FormatMessageExpected =
        "414553430101" + "000102030405060708090a0b"
        + "7b403f3b05f534d4ad5fe1acd98aa9c9a3a2427b012dd9739811" + "d610c5e963b7bd0a57920cc1d1dedf72";

    internal const int FormatValue = 123456789;
    internal const string FormatValueExpected =
        "414553430103" + "000102030405060708090a0b" + "3b10a12370" + "b9edf0e03fa34acfa9ec522879ba0781";

    internal const int FormatStreamLength = 150_000;

    /// <summary>SHA-256 of the 150,093-byte encrypted stream (45-byte header, three chunks with 16-byte tags).</summary>
    internal const string FormatStreamSha256 = "c244bbee2987277d03c0458ee132493df2a784180d94ad68a3d677aadb8161ee";

    /// <summary>150,000 bytes (three chunks: two full, one partial) of a simple repeating pattern.</summary>
    internal static byte[] FormatStreamPlaintext()
    {
        var data = new byte[FormatStreamLength];
        for (int i = 0; i < data.Length; i++)
        {
            data[i] = (byte)(i % 251);
        }

        return data;
    }
}
