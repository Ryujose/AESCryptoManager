using AESCryptoManager.App.ViewModels;
using Microsoft.UI.Xaml.Controls;

namespace AESCryptoManager.App.Pages;

public sealed partial class KeysPage : Page
{
    public KeysPage() => InitializeComponent();

    /// <summary>Set by MainWindow right after construction, before the page is first shown.</summary>
    public KeysViewModel ViewModel { get; set; } = null!;

    // ListView.SelectedItem is an object, so the selection flows back to the view model here.
    private void OnKeySelectionChanged(object sender, SelectionChangedEventArgs e) =>
        ViewModel.SelectedKeyName = KeyList.SelectedItem as string;
}
