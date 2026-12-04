using AESCryptoManager.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AESCryptoManager.App.Controls;

/// <summary>Percent, bytes, speed and time left of a file operation, shown on the Files, Batch and Log pages.</summary>
public sealed partial class TransferProgressControl : UserControl
{
    public static readonly DependencyProperty ProgressProperty = DependencyProperty.Register(
        nameof(Progress),
        typeof(TransferProgress),
        typeof(TransferProgressControl),
        new PropertyMetadata(null, (control, _) => ((TransferProgressControl)control).Bindings.Update()));

    public TransferProgressControl() => InitializeComponent();

    /// <summary>Set by the page from its view model.</summary>
    public TransferProgress Progress
    {
        get => (TransferProgress)GetValue(ProgressProperty);
        set => SetValue(ProgressProperty, value);
    }
}
