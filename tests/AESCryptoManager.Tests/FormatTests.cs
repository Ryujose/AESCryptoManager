using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using AESCryptoManager.Internal;

namespace AESCryptoManager.Tests;

/// <summary>
/// Pins data format v1. The vector tests must pass unchanged on both backends; the layout tests
/// rebuild payloads by hand from docs/format-v1.md, so the code and the specification can't drift apart.
/// </summary>
[TestClass]
public sealed class FormatTests
{
    private static readonly byte[] KeyBytes = TestVectors.TestKeyBytes();

    [TestMethod]
    public void MessageVector_IsReproducedExactly()
    {
        using EncryptionKey key = EncryptionKey.FromBytes(KeyBytes);
        byte[] plaintext = Encoding.UTF8.GetBytes(TestVectors.FormatMessagePlaintext);
        byte[] associatedData = Encoding.UTF8.GetBytes(TestVectors.FormatMessageAssociatedData);

        byte[] sealedData = new CryptoManager(key, new DeterministicRandom().Fill).Encrypt(plaintext, associatedData);

        Assert.AreEqual(TestVectors.FormatMessageExpected, Hex.Format(sealedData));
        Assert.AreEqual(
            TestVectors.FormatMessagePlaintext,
            new CryptoManager(key).DecryptString(Hex.Parse(TestVectors.FormatMessageExpected), associatedData));
    }

    [TestMethod]
    public void ValueVector_IsReproducedExactly()
    {
        using EncryptionKey key = EncryptionKey.FromBytes(KeyBytes);

        byte[] sealedData = new CryptoManager(key, new DeterministicRandom().Fill).EncryptValue(TestVectors.FormatValue);

        Assert.AreEqual(TestVectors.FormatValueExpected, Hex.Format(sealedData));
        Assert.AreEqual(TestVectors.FormatValue, new CryptoManager(key).DecryptInt32(Hex.Parse(TestVectors.FormatValueExpected)));
    }

    [TestMethod]
    public void StreamVector_IsReproducedExactly()
    {
        using EncryptionKey key = EncryptionKey.FromBytes(KeyBytes);
        using var encrypted = new MemoryStream();

        new CryptoManager(key, new DeterministicRandom().Fill)
            .Encrypt(new MemoryStream(TestVectors.FormatStreamPlaintext()), encrypted);

        Assert.AreEqual(TestVectors.FormatStreamSha256, Hex.Format(SHA256.HashData(encrypted.ToArray())));
        using var decrypted = new MemoryStream();
        new CryptoManager(key).Decrypt(new MemoryStream(encrypted.ToArray()), decrypted);
        Assert.AreEqual(Hex.Format(TestVectors.FormatStreamPlaintext()), Hex.Format(decrypted.ToArray()));
    }

    [TestMethod]
    public void MessageLayout_MatchesTheSpecification()
    {
        byte[] plaintext = Data.Pattern(40);
        byte[] associatedData = Encoding.UTF8.GetBytes("context");
        byte[] header = [0x41, 0x45, 0x53, 0x43, 0x01, 0x01]; // "AESC", version 1, kind 1 (message)
        byte[] nonce = Hex.Parse("000102030405060708090a0b"); // the first 12 bytes of DeterministicRandom
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        AesGcmBackend.Encrypt(KeyBytes, nonce, plaintext, ciphertext, tag, [.. header, .. associatedData]);
        byte[] expected = [.. header, .. nonce, .. ciphertext, .. tag];

        using EncryptionKey key = EncryptionKey.FromBytes(KeyBytes);
        byte[] actual = new CryptoManager(key, new DeterministicRandom().Fill).Encrypt(plaintext, associatedData);

        Assert.AreEqual(Hex.Format(expected), Hex.Format(actual));
    }

    [TestMethod]
    public void StreamLayout_MatchesTheSpecification()
    {
        byte[] plaintext = Data.Pattern(150_000);
        byte[] salt = Hex.Parse("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"); // DeterministicRandom, bytes 0-31
        byte[] noncePrefix = Hex.Parse("20212223242526");                                                // DeterministicRandom, bytes 32-38
        byte[] header = [0x41, 0x45, 0x53, 0x43, 0x01, 0x02, .. salt, .. noncePrefix];                   // kind 2 (stream)
        var chunkKey = new byte[32];
        AesGcmBackend.DeriveKey(KeyBytes, salt, header.AsSpan(0, 6), chunkKey);

        var expected = new List<byte>(header);
        int[] chunkStarts = [0, 65536, 131072];
        for (int index = 0; index < chunkStarts.Length; index++)
        {
            bool isLast = index == chunkStarts.Length - 1;
            int start = chunkStarts[index];
            int length = isLast ? plaintext.Length - start : 65536;
            var nonce = new byte[12];
            noncePrefix.CopyTo(nonce, 0);
            BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(7), (uint)index);
            nonce[11] = isLast ? (byte)1 : (byte)0;
            var ciphertext = new byte[length];
            var tag = new byte[16];
            AesGcmBackend.Encrypt(chunkKey, nonce, plaintext.AsSpan(start, length), ciphertext, tag, default);
            expected.AddRange(ciphertext);
            expected.AddRange(tag);
        }

        using EncryptionKey key = EncryptionKey.FromBytes(KeyBytes);
        using var actual = new MemoryStream();
        new CryptoManager(key, new DeterministicRandom().Fill).Encrypt(new MemoryStream(plaintext), actual);

        Assert.AreEqual(Hex.Format(expected.ToArray()), Hex.Format(actual.ToArray()));
    }

    [TestMethod]
    public void EmptyStream_IsAHeaderAndOneEmptyLastChunk()
    {
        using EncryptionKey key = EncryptionKey.FromBytes(KeyBytes);
        using var encrypted = new MemoryStream();

        new CryptoManager(key).Encrypt(new MemoryStream(), encrypted);

        Assert.AreEqual(45 + 16, encrypted.Length);
    }
}
