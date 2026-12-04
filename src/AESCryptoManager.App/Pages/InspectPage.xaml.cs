using AESCryptoManager.App.ViewModels;
using Microsoft.UI.Xaml.Controls;

namespace AESCryptoManager.App.Pages;

public sealed partial class InspectPage : Page
{
    public InspectPage() => InitializeComponent();

    /// <summary>Set by MainWindow right after construction, before the page is first shown.</summary>
    public InspectViewModel ViewModel { get; set; } = null!;
}
