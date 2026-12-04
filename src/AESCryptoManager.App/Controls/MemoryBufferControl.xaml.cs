using AESCryptoManager.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AESCryptoManager.App.Controls;

/// <summary>The memory buffer setting, shown on the Files, Batch and Log pages.</summary>
public sealed partial class MemoryBufferControl : UserControl
{
    public static readonly DependencyProperty MemoryBufferProperty = DependencyProperty.Register(
        nameof(MemoryBuffer),
        typeof(MemoryBufferViewModel),
        typeof(MemoryBufferControl),
        new PropertyMetadata(null, (control, _) => ((MemoryBufferControl)control).Bindings.Update()));

    public MemoryBufferControl() => InitializeComponent();

    /// <summary>Set by the page from its view model.</summary>
    public MemoryBufferViewModel MemoryBuffer
    {
        get => (MemoryBufferViewModel)GetValue(MemoryBufferProperty);
        set => SetValue(MemoryBufferProperty, value);
    }
}
