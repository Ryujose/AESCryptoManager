using AESCryptoManager.App.ViewModels;
using Microsoft.UI.Xaml.Controls;

namespace AESCryptoManager.App.Pages;

public sealed partial class ValuesPage : Page
{
    public ValuesPage() => InitializeComponent();

    /// <summary>Set by MainWindow right after construction, before the page is first shown.</summary>
    public ValuesViewModel ViewModel { get; set; } = null!;
}
