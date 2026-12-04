using AESCryptoManager.App.ViewModels;
using Microsoft.UI.Xaml.Controls;

namespace AESCryptoManager.App.Pages;

public sealed partial class BatchPage : Page
{
    public BatchPage() => InitializeComponent();

    /// <summary>Set by MainWindow right after construction, before the page is first shown.</summary>
    public BatchViewModel ViewModel { get; set; } = null!;
}
