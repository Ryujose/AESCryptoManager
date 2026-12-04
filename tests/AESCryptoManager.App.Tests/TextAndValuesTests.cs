using AESCryptoManager.App.Services;
using AESCryptoManager.App.ViewModels;
using AESCryptoManager.Tests;

namespace AESCryptoManager.App.Tests;

[TestClass]
public sealed class TextViewModelTests
{
    private readonly InMemoryKeyStore _store = new();
    private readonly FakePlatform _platform = new();
    private KeySession _session = null!;
    private TextViewModel _viewModel = null!;

    [TestInitialize]
    public void Create()
    {
        _session = new KeySession(_store);
        _viewModel = new TextViewModel(_session, _platform);
    }

    [TestMethod]
    public async Task EncryptThenDecrypt_RestoresTheText()
    {
        _viewModel.PlainText = "Hola, ñandú 🐉";

        await _viewModel.EncryptCommand.ExecuteAsync(null);
        string encrypted = _viewModel.EncryptedText;
        _viewModel.PlainText = string.Empty;
        await _viewModel.DecryptCommand.ExecuteAsync(null);

        Assert.IsFalse(_viewModel.IsError, _viewModel.Status);
        Assert.AreEqual("Hola, ñandú 🐉", _viewModel.PlainText);
        Assert.IsTrue(Convert.FromBase64String(encrypted).Length > 34);
    }

    [TestMethod]
    public async Task Output_DecryptsWithTheLibraryAndTheSameKey()
    {
        _viewModel.PlainText = "player data";
        _viewModel.AssociatedData = "slot-1";
        await _viewModel.EncryptCommand.ExecuteAsync(null);

        using EncryptionKey key = EncryptionKey.FromBytes(_store.RawKey(KeySession.DefaultKeyName));
        string decrypted = new CryptoManager(key).DecryptString(Convert.FromBase64String(_viewModel.EncryptedText), "slot-1"u8);

        Assert.AreEqual("player data", decrypted);
    }

    [TestMethod]
    public async Task Decrypt_WithOtherAssociatedData_ShowsTheGenericError()
    {
        _viewModel.PlainText = "secret";
        _viewModel.AssociatedData = "slot-1";
        await _viewModel.EncryptCommand.ExecuteAsync(null);

        _viewModel.AssociatedData = "slot-2";
        await _viewModel.DecryptCommand.ExecuteAsync(null);

        Assert.IsTrue(_viewModel.IsError);
        Assert.AreEqual(Expect.DecryptionFailedMessage, _viewModel.Status);
        Assert.AreEqual("secret", _viewModel.PlainText, "A failed decryption doesn't change the text.");
    }

    [TestMethod]
    public async Task Decrypt_WithAnotherKey_Fails()
    {
        _viewModel.PlainText = "secret";
        await _viewModel.EncryptCommand.ExecuteAsync(null);

        _session.ActiveKeyName = "other";
        await _viewModel.DecryptCommand.ExecuteAsync(null);

        Assert.AreEqual(Expect.DecryptionFailedMessage, _viewModel.Status);
    }

    [TestMethod]
    public async Task Decrypt_InvalidBase64_SaysSo()
    {
        _viewModel.EncryptedText = "not base64!";

        await _viewModel.DecryptCommand.ExecuteAsync(null);

        Assert.IsTrue(_viewModel.IsError);
        Assert.AreEqual("That isn't valid Base64.", _viewModel.Status);
    }

    [TestMethod]
    public async Task CopyEncrypted_CopiesTheBase64_AsNormalText()
    {
        _viewModel.PlainText = "x";
        await _viewModel.EncryptCommand.ExecuteAsync(null);

        await _viewModel.CopyEncryptedCommand.ExecuteAsync(null);

        Assert.AreEqual(_viewModel.EncryptedText, _platform.ClipboardText);
        Assert.IsFalse(_platform.ClipboardWasSensitive);
    }
}

[TestClass]
public sealed class ValuesViewModelTests
{
    private readonly InMemoryKeyStore _store = new();
    private ValuesViewModel _viewModel = null!;

    [TestInitialize]
    public void Create() => _viewModel = new ValuesViewModel(new KeySession(_store));

    [TestMethod]
    [DataRow(0, "42")]
    [DataRow(1, "-9000000000")]
    [DataRow(2, "3.14")]
    [DataRow(3, "1.20")]
    [DataRow(4, "true")]
    [DataRow(5, "ñ")]
    [DataRow(6, "255")]
    [DataRow(7, "2026-12-04T10:30:00.0000000Z")]
    [DataRow(8, "AQID")]
    public async Task EveryType_RoundTrips(int typeIndex, string value)
    {
        _viewModel.SelectedTypeIndex = typeIndex;
        _viewModel.ValueText = value;

        await _viewModel.EncryptCommand.ExecuteAsync(null);
        _viewModel.ValueText = string.Empty;
        await _viewModel.DecryptCommand.ExecuteAsync(null);

        Assert.IsFalse(_viewModel.IsError, _viewModel.Status);
        Assert.AreEqual(value, _viewModel.ValueText);
    }

    [TestMethod]
    public async Task Output_IsWhatTheLibrarysEncryptValueProduces()
    {
        _viewModel.SelectedTypeIndex = 1; // long
        _viewModel.ValueText = "250";
        await _viewModel.EncryptCommand.ExecuteAsync(null);

        using EncryptionKey key = EncryptionKey.FromBytes(_store.RawKey(KeySession.DefaultKeyName));
        long decrypted = new CryptoManager(key).DecryptInt64(Convert.FromBase64String(_viewModel.EncryptedText));

        Assert.AreEqual(250L, decrypted);
    }

    [TestMethod]
    public async Task InvalidValue_ExplainsTheExpectedFormat()
    {
        _viewModel.SelectedTypeIndex = 2; // double
        _viewModel.ValueText = "3,14";

        await _viewModel.EncryptCommand.ExecuteAsync(null);

        Assert.IsTrue(_viewModel.IsError);
        Assert.Contains("isn't a valid double", _viewModel.Status);
        Assert.Contains("dot", _viewModel.Status);
        Assert.AreEqual(string.Empty, _viewModel.EncryptedText);
    }

    [TestMethod]
    public async Task DecryptingAsTheWrongType_Fails()
    {
        _viewModel.SelectedTypeIndex = 0; // int
        _viewModel.ValueText = "42";
        await _viewModel.EncryptCommand.ExecuteAsync(null);

        _viewModel.SelectedTypeIndex = 1; // long
        await _viewModel.DecryptCommand.ExecuteAsync(null);

        Assert.AreEqual(Expect.DecryptionFailedMessage, _viewModel.Status);
    }
}
