using AESCryptoManager.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AESCryptoManager.App.Pages;

public sealed partial class LogPage : Page
{
    public LogPage()
    {
        InitializeComponent();
        Loaded += OnFirstLoaded;
    }

    /// <summary>Set by MainWindow right after construction, before the page is first shown.</summary>
    public LogViewModel ViewModel { get; set; } = null!;

    // Show the existing entries the first time the page opens.
    private void OnFirstLoaded(object sender, RoutedEventArgs e)
    {
        Loaded -= OnFirstLoaded;
        ViewModel.LoadCommand.Execute(null);
    }
}
