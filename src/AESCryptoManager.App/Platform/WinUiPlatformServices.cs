using AESCryptoManager.App.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Windows.Storage.Pickers;
using Windows.ApplicationModel.DataTransfer;

namespace AESCryptoManager.App.Platform;

/// <summary>The Windows implementations of the pickers, clipboard and confirmation dialogs used by the view models.</summary>
internal sealed class WinUiPlatformServices(Window window) : IFileDialogService, IClipboardService, IDialogService
{
    public async Task<string?> PickOpenFileAsync()
    {
        var picker = new FileOpenPicker(window.AppWindow.Id);
        picker.FileTypeFilter.Add("*");
        PickFileResult? result = await picker.PickSingleFileAsync();
        return result?.Path;
    }

    public async Task<string?> PickSaveFileAsync(string suggestedFileName)
    {
        string extension = Path.GetExtension(suggestedFileName);
        var picker = new FileSavePicker(window.AppWindow.Id)
        {
            SuggestedFileName = Path.GetFileNameWithoutExtension(suggestedFileName),
        };
        if (extension.Length > 0)
        {
            string label = string.Equals(extension, EncryptedFileNames.Extension, StringComparison.OrdinalIgnoreCase)
                ? "Encrypted file"
                : $"{extension.TrimStart('.').ToUpperInvariant()} file";
            picker.FileTypeChoices.Add(label, [extension]);
        }
        else
        {
            picker.FileTypeChoices.Add("File", [".bin"]);
        }

        PickFileResult? result = await picker.PickSaveFileAsync();
        return result?.Path;
    }

    public async Task<string?> PickFolderAsync()
    {
        var picker = new FolderPicker(window.AppWindow.Id);
        PickFolderResult? result = await picker.PickSingleFolderAsync();
        return result?.Path;
    }

    public void SetText(string text, bool isSensitive = false)
    {
        var package = new DataPackage();
        package.SetText(text);
        if (isSensitive)
        {
            Clipboard.SetContentWithOptions(package, new ClipboardContentOptions { IsAllowedInHistory = false, IsRoamable = false });
        }
        else
        {
            Clipboard.SetContent(package);
        }
    }

    public async Task<bool> ConfirmAsync(string title, string message, string confirmButtonText)
    {
        var dialog = new ContentDialog
        {
            Title = title,
            Content = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap },
            PrimaryButtonText = confirmButtonText,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = window.Content.XamlRoot,
        };
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    }
}
