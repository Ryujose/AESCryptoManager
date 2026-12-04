using AESCryptoManager.Internal;

namespace AESCryptoManager.Tests;

/// <summary>
/// Official vectors for the two primitives, run against whichever backend this build uses:
/// System.Security.Cryptography (net11.0) or BouncyCastle (netstandard2.1).
/// </summary>
[TestClass]
public sealed class BackendKnownAnswerTests
{
    [TestMethod]
    [DataRow("PT0-AAD0")]
    [DataRow("PT128-AAD0")]
    [DataRow("PT0-AAD128")]
    [DataRow("PT128-AAD128")]
    [DataRow("PT104-AAD160")]
    [DataRow("PT408-AAD720")]
    public void AesGcmEncrypt_MatchesNistVector(string name)
    {
        GcmVector vector = TestVectors.Encrypt(name);
        byte[] plaintext = vector.Plaintext;
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[AesGcmBackend.TagSize];

        AesGcmBackend.Encrypt(vector.Key, vector.Nonce, plaintext, ciphertext, tag, vector.AssociatedData);

        Assert.AreEqual(Hex.Format(vector.Ciphertext), Hex.Format(ciphertext));
        Assert.AreEqual(Hex.Format(vector.Tag), Hex.Format(tag));
    }

    [TestMethod]
    [DataRow("PT0-AAD0")]
    [DataRow("PT128-AAD0")]
    [DataRow("PT0-AAD128")]
    [DataRow("PT128-AAD128")]
    [DataRow("PT104-AAD160")]
    [DataRow("PT408-AAD720")]
    public void AesGcmDecrypt_MatchesNistVector(string name) =>
        AssertDecryptsTo(TestVectors.Encrypt(name));

    [TestMethod]
    public void AesGcmDecrypt_AcceptsNistDecryptVector() =>
        AssertDecryptsTo(TestVectors.NistDecrypt);

    [TestMethod]
    [DataRow("FAIL-1")]
    [DataRow("FAIL-2")]
    public void AesGcmDecrypt_RejectsNistFailVector(string name)
    {
        GcmVector vector = TestVectors.Rejected(name);
        var plaintext = new byte[vector.Ciphertext.Length];

        bool verified = AesGcmBackend.TryDecrypt(
            vector.Key, vector.Nonce, vector.Ciphertext, vector.Tag, plaintext, vector.AssociatedData);

        Assert.IsFalse(verified);
    }

    [TestMethod]
    public void AesGcmDecrypt_RejectsAChangedTag()
    {
        GcmVector vector = TestVectors.Encrypt("PT128-AAD128");
        var plaintext = new byte[vector.Ciphertext.Length];

        bool verified = AesGcmBackend.TryDecrypt(
            vector.Key, vector.Nonce, vector.Ciphertext, Data.FlipBit(vector.Tag, 15), plaintext, vector.AssociatedData);

        Assert.IsFalse(verified);
        Assert.AreEqual(new string('0', plaintext.Length * 2), Hex.Format(plaintext), "No unverified plaintext may leak out.");
    }

    [TestMethod]
    [DataRow("A.1")]
    [DataRow("A.2")]
    public void HkdfSha256_MatchesRfc5869(string name)
    {
        HkdfVector vector = TestVectors.Hkdf(name);
        var output = new byte[vector.Output.Length];

        AesGcmBackend.DeriveKey(vector.InputKey, vector.Salt, vector.Info, output);

        Assert.AreEqual(Hex.Format(vector.Output), Hex.Format(output));
    }

    private static void AssertDecryptsTo(GcmVector vector)
    {
        var plaintext = new byte[vector.Ciphertext.Length];

        bool verified = AesGcmBackend.TryDecrypt(
            vector.Key, vector.Nonce, vector.Ciphertext, vector.Tag, plaintext, vector.AssociatedData);

        Assert.IsTrue(verified);
        Assert.AreEqual(Hex.Format(vector.Plaintext), Hex.Format(plaintext));
    }
}
