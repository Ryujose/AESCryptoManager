using AESCryptoManager.App.Services;
using AESCryptoManager.App.ViewModels;
using AESCryptoManager.Tests;

namespace AESCryptoManager.App.Tests;

[TestClass]
public sealed class KeysViewModelTests
{
    private readonly InMemoryKeyStore _store = new();
    private readonly FakePlatform _platform = new();
    private KeySession _session = null!;
    private KeysViewModel _viewModel = null!;

    [TestInitialize]
    public void Create()
    {
        using (_store.GetOrCreate("default"))
        using (_store.GetOrCreate("unity"))
        {
        }

        _session = new KeySession(_store);
        _viewModel = new KeysViewModel(_session, _platform, _platform);
    }

    [TestMethod]
    public void ListsStoredKeys_AndSelectsTheActiveOne()
    {
        CollectionAssert.AreEqual(new[] { "default", "unity" }, _viewModel.KeyNames.ToArray());
        Assert.AreEqual("default", _viewModel.SelectedKeyName);
        Assert.IsTrue(_viewModel.HasKeys);
    }

    [TestMethod]
    public void AnEmptyStore_SaysSo()
    {
        var viewModel = new KeysViewModel(new KeySession(new InMemoryKeyStore()), _platform, _platform);

        Assert.IsTrue(viewModel.HasNoKeys);
        Assert.IsNull(viewModel.SelectedKeyName);
    }

    [TestMethod]
    public async Task Create_AddsAKey_AndRejectsDuplicates()
    {
        _viewModel.NewKeyName = "backup";
        await _viewModel.CreateCommand.ExecuteAsync(null);

        CollectionAssert.Contains(_viewModel.KeyNames.ToArray(), "backup");
        Assert.AreEqual("backup", _viewModel.SelectedKeyName);

        _viewModel.NewKeyName = "BACKUP";
        await _viewModel.CreateCommand.ExecuteAsync(null);
        Assert.IsTrue(_viewModel.IsError);
        Assert.Contains("already a key", _viewModel.Status);
    }

    [TestMethod]
    public async Task UseSelected_SwitchesTheActiveKey()
    {
        var changed = new List<string?>();
        _viewModel.PropertyChanged += (_, e) => changed.Add(e.PropertyName);
        _viewModel.SelectedKeyName = "unity";

        await _viewModel.UseSelectedCommand.ExecuteAsync(null);

        Assert.AreEqual("unity", _session.ActiveKeyName);
        Assert.AreEqual("unity", _viewModel.ActiveKeyName);
        CollectionAssert.Contains(changed, nameof(KeysViewModel.ActiveKeyName));
    }

    [TestMethod]
    public async Task Delete_OnlyAfterConfirmation_AndFallsBackToDefault()
    {
        _viewModel.SelectedKeyName = "unity";
        await _viewModel.UseSelectedCommand.ExecuteAsync(null);

        _platform.ConfirmAnswer = false;
        await _viewModel.DeleteCommand.ExecuteAsync(null);
        CollectionAssert.Contains(_store.GetNames().ToArray(), "unity");

        _platform.ConfirmAnswer = true;
        await _viewModel.DeleteCommand.ExecuteAsync(null);
        CollectionAssert.DoesNotContain(_store.GetNames().ToArray(), "unity");
        Assert.AreEqual(KeySession.DefaultKeyName, _session.ActiveKeyName);
    }

    [TestMethod]
    public async Task Export_CopiesTheKeyAsSensitive_OnlyAfterConfirmation()
    {
        _viewModel.SelectedKeyName = "unity";

        _platform.ConfirmAnswer = false;
        await _viewModel.ExportCommand.ExecuteAsync(null);
        Assert.IsNull(_platform.ClipboardText);

        _platform.ConfirmAnswer = true;
        await _viewModel.ExportCommand.ExecuteAsync(null);
        Assert.AreEqual(Convert.ToBase64String(_store.RawKey("unity")), _platform.ClipboardText);
        Assert.IsTrue(_platform.ClipboardWasSensitive);
        Assert.IsFalse(_viewModel.Status.Contains(_platform.ClipboardText!, StringComparison.Ordinal), "The key must not be shown.");
    }

    [TestMethod]
    public async Task ExportedKey_ImportedElsewhere_DecryptsTheSameData()
    {
        _viewModel.SelectedKeyName = "unity";
        await _viewModel.ExportCommand.ExecuteAsync(null);
        byte[] sealedData = new KeySession(_store) { ActiveKeyName = "unity" }.Use(crypto => crypto.EncryptString("save game"));

        var otherStore = new InMemoryKeyStore();
        var otherSession = new KeySession(otherStore);
        var otherViewModel = new KeysViewModel(otherSession, _platform, _platform)
        {
            NewKeyName = "from-pc",
            ImportText = _platform.ClipboardText!,
        };
        await otherViewModel.ImportCommand.ExecuteAsync(null);
        otherSession.ActiveKeyName = "from-pc";

        Assert.IsFalse(otherViewModel.IsError, otherViewModel.Status);
        Assert.AreEqual(string.Empty, otherViewModel.ImportText, "The imported key is cleared from the form.");
        Assert.AreEqual("save game", otherSession.Use(crypto => crypto.DecryptString(sealedData)));
    }

    [TestMethod]
    [DataRow("not base64!", "That isn't valid Base64.")]
    [DataRow("AQID", "A key is exactly 32 bytes: 44 Base64 characters ending in \"=\".")]
    public async Task Import_RejectsInvalidKeys(string importText, string expectedMessage)
    {
        _viewModel.NewKeyName = "new";
        _viewModel.ImportText = importText;

        await _viewModel.ImportCommand.ExecuteAsync(null);

        Assert.AreEqual(expectedMessage, _viewModel.Status);
        CollectionAssert.DoesNotContain(_store.GetNames().ToArray(), "new");
    }

    [TestMethod]
    public async Task Import_OverAnExistingKey_NeedsConfirmation()
    {
        byte[] before = (byte[])_store.RawKey("unity").Clone();
        _viewModel.NewKeyName = "unity";
        _viewModel.ImportText = Convert.ToBase64String(TestVectors.TestKeyBytes());
        _platform.ConfirmAnswer = false;

        await _viewModel.ImportCommand.ExecuteAsync(null);

        CollectionAssert.AreEqual(new[] { "Replace key?" }, _platform.ConfirmTitles);
        Assert.AreEqual(Convert.ToBase64String(before), Convert.ToBase64String(_store.RawKey("unity")));
    }

    [TestMethod]
    public async Task ActionsWithoutASelection_AreExplained()
    {
        _viewModel.SelectedKeyName = null;

        await _viewModel.ExportCommand.ExecuteAsync(null);

        Assert.AreEqual("Select a key in the list first.", _viewModel.Status);
    }
}

[TestClass]
public sealed class KeySessionTests
{
    [TestMethod]
    public void TheActiveKey_IsCreatedOnFirstUse()
    {
        var store = new InMemoryKeyStore();
        var session = new KeySession(store);

        Assert.AreEqual(0, store.GetNames().Count);
        session.Use(crypto => crypto.EncryptString("x"));

        CollectionAssert.AreEqual(new[] { KeySession.DefaultKeyName }, store.GetNames().ToArray());
    }

    [TestMethod]
    public async Task Cancel_StopsALongOperation()
    {
        var viewModel = new SlowViewModel();

        Task running = viewModel.StartAsync();
        Assert.IsTrue(viewModel.IsBusy);
        viewModel.CancelCommand.Execute(null);
        await running;

        Assert.IsFalse(viewModel.IsBusy);
        Assert.IsTrue(viewModel.IsError);
        Assert.AreEqual("Cancelled.", viewModel.Status);
    }

    private sealed class SlowViewModel : PageViewModel
    {
        public Task StartAsync() => RunAsync(async cancellationToken =>
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return "done";
        });
    }
}
