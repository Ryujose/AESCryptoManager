using AESCryptoManager.App.ViewModels;
using Microsoft.UI.Xaml.Controls;

namespace AESCryptoManager.App.Pages;

public sealed partial class FilesPage : Page
{
    public FilesPage() => InitializeComponent();

    /// <summary>Set by MainWindow right after construction, before the page is first shown.</summary>
    public FilesViewModel ViewModel { get; set; } = null!;
}
