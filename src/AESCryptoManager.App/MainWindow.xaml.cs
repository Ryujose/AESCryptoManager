using AESCryptoManager.App.Pages;
using AESCryptoManager.App.Platform;
using AESCryptoManager.App.Services;
using AESCryptoManager.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Graphics;

namespace AESCryptoManager.App;

/// <summary>The only window, and the app's composition root: it creates the services, view models and pages.</summary>
public sealed partial class MainWindow : Window
{
    private readonly Dictionary<string, Page> _pages;

    public MainWindow()
    {
        var platform = new WinUiPlatformServices(this);
        KeySession = new KeySession(new WindowsKeyStoreAdapter());
        var memoryBuffer = new MemoryBufferViewModel(new RegistrySettingsStore());
        _pages = new Dictionary<string, Page>(StringComparer.Ordinal)
        {
            ["Text"] = new TextPage { ViewModel = new TextViewModel(KeySession, platform) },
            ["Values"] = new ValuesPage { ViewModel = new ValuesViewModel(KeySession) },
            ["Files"] = new FilesPage { ViewModel = new FilesViewModel(KeySession, memoryBuffer, platform, platform) },
            ["Batch"] = new BatchPage { ViewModel = new BatchViewModel(KeySession, memoryBuffer, platform, platform) },
            ["Log"] = new LogPage { ViewModel = new LogViewModel(KeySession, memoryBuffer, platform, LogViewModel.DefaultLogPath) },
            ["Inspect"] = new InspectPage { ViewModel = new InspectViewModel(platform) },
            ["Keys"] = new KeysPage { ViewModel = new KeysViewModel(KeySession, platform, platform) },
        };

        InitializeComponent();
        AppWindow.Resize(new SizeInt32(1100, 780));
        Navigation.SelectedItem = Navigation.MenuItems[0];
    }

    public KeySession KeySession { get; }

    private void OnNavigationSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItem is NavigationViewItem { Tag: string tag } && _pages.TryGetValue(tag, out Page? page))
        {
            sender.Content = page;
        }
    }
}
