using System.Globalization;
using System.Text;

namespace AESCryptoManager.Tests;

[TestClass]
public sealed class ValueTests
{
    private EncryptionKey _key = null!;
    private CryptoManager _manager = null!;

    [TestInitialize]
    public void CreateManager()
    {
        _key = EncryptionKey.FromBytes(TestVectors.TestKeyBytes());
        _manager = new CryptoManager(_key);
    }

    [TestCleanup]
    public void DisposeKey() => _key.Dispose();

    [TestMethod]
    public void Int32_RoundTrips()
    {
        foreach (int value in new[] { 0, 1, -1, 123456789, int.MinValue, int.MaxValue })
        {
            Assert.AreEqual(value, _manager.DecryptInt32(_manager.EncryptValue(value)));
        }
    }

    [TestMethod]
    public void Int64_RoundTrips()
    {
        foreach (long value in new[] { 0L, -1L, 1L << 40, long.MinValue, long.MaxValue })
        {
            Assert.AreEqual(value, _manager.DecryptInt64(_manager.EncryptValue(value)));
        }
    }

    [TestMethod]
    public void Double_RoundTripsBitForBit()
    {
        foreach (double value in new[] { 0.0, -0.0, Math.PI, double.Epsilon, double.MaxValue, double.NaN, double.NegativeInfinity })
        {
            double result = _manager.DecryptDouble(_manager.EncryptValue(value));
            Assert.AreEqual(BitConverter.DoubleToInt64Bits(value), BitConverter.DoubleToInt64Bits(result));
        }
    }

    [TestMethod]
    public void Float_IsWidenedToDouble()
    {
        const float value = 1.1f;

        Assert.AreEqual((double)value, _manager.DecryptDouble(_manager.EncryptValue(value)));
    }

    [TestMethod]
    public void Decimal_RoundTripsWithItsScale()
    {
        foreach (decimal value in new[] { 0m, 1.20m, -0.000001m, 79228162514264337593543950335m, decimal.MinValue })
        {
            decimal result = _manager.DecryptDecimal(_manager.EncryptValue(value));
            Assert.AreEqual(value.ToString(CultureInfo.InvariantCulture), result.ToString(CultureInfo.InvariantCulture));
        }
    }

    [TestMethod]
    public void Boolean_RoundTrips()
    {
        Assert.IsTrue(_manager.DecryptBoolean(_manager.EncryptValue(true)));
        Assert.IsFalse(_manager.DecryptBoolean(_manager.EncryptValue(false)));
    }

    [TestMethod]
    public void Char_RoundTrips()
    {
        foreach (char value in new[] { 'a', '\0', 'ñ', '\uD83D', char.MaxValue })
        {
            Assert.AreEqual(value, _manager.DecryptChar(_manager.EncryptValue(value)));
        }
    }

    [TestMethod]
    public void Byte_RoundTrips()
    {
        foreach (byte value in new byte[] { 0, 7, 255 })
        {
            Assert.AreEqual(value, _manager.DecryptByte(_manager.EncryptValue(value)));
        }
    }

    [TestMethod]
    public void DateTime_RoundTripsTicksAndKind()
    {
        DateTime[] values =
        [
            DateTime.MinValue,
            DateTime.MaxValue,
            new DateTime(2026, 12, 4, 10, 30, 15, DateTimeKind.Utc).AddTicks(1234),
            new DateTime(2026, 12, 4, 10, 30, 15, DateTimeKind.Local),
            new DateTime(2026, 12, 4, 10, 30, 15, DateTimeKind.Unspecified),
        ];

        foreach (DateTime value in values)
        {
            DateTime result = _manager.DecryptDateTime(_manager.EncryptValue(value));
            Assert.AreEqual(value.Ticks, result.Ticks);
            Assert.AreEqual(value.Kind, result.Kind);
        }
    }

    [TestMethod]
    public void ByteArray_RoundTrips()
    {
        foreach (int length in new[] { 0, 3, 100_000 })
        {
            byte[] value = Data.Pattern(length);
            Assert.AreEqual(Hex.Format(value), Hex.Format(_manager.DecryptByteArray(_manager.EncryptValue(value))));
        }
    }

    [TestMethod]
    public void Int32_EncryptsTo39Bytes() =>
        Assert.AreEqual(39, _manager.EncryptValue(42).Length);

    [TestMethod]
    public void WrongType_IsRejected()
    {
        byte[] sealedInt = _manager.EncryptValue(42);

        Expect.DecryptionFailure(() => _manager.DecryptInt64(sealedInt));
        Expect.DecryptionFailure(() => _manager.DecryptDouble(sealedInt));
        Expect.DecryptionFailure(() => _manager.DecryptDecimal(sealedInt));
        Expect.DecryptionFailure(() => _manager.DecryptBoolean(sealedInt));
        Expect.DecryptionFailure(() => _manager.DecryptChar(sealedInt));
        Expect.DecryptionFailure(() => _manager.DecryptByte(sealedInt));
        Expect.DecryptionFailure(() => _manager.DecryptDateTime(sealedInt));
        Expect.DecryptionFailure(() => _manager.DecryptByteArray(sealedInt));
    }

    [TestMethod]
    public void ValuesAndMessages_CannotBeMixedUp()
    {
        Expect.DecryptionFailure(() => _manager.Decrypt(_manager.EncryptValue(42)));
        Expect.DecryptionFailure(() => _manager.DecryptInt32(_manager.Encrypt(BitConverter.GetBytes(42))));
        Expect.DecryptionFailure(() => _manager.DecryptByteArray(_manager.Encrypt([1, 2, 3])));
    }

    [TestMethod]
    public void Values_RespectAssociatedData()
    {
        byte[] context = Encoding.UTF8.GetBytes("player-7");
        byte[] sealedData = _manager.EncryptValue(250L, context);

        Assert.AreEqual(250L, _manager.DecryptInt64(sealedData, context));
        Expect.DecryptionFailure(() => _manager.DecryptInt64(sealedData));
    }

    [TestMethod]
    public void TamperedValue_IsRejected()
    {
        byte[] sealedData = _manager.EncryptValue(DateTime.UtcNow);

        Expect.DecryptionFailure(() => _manager.DecryptDateTime(Data.FlipBit(sealedData, sealedData.Length - 20)));
    }

    [TestMethod]
    public void NullByteArray_IsRejected() =>
        Assert.ThrowsExactly<ArgumentNullException>(() => _manager.EncryptValue((byte[])null!));
}
