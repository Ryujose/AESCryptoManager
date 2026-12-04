using Microsoft.UI.Xaml.Controls;

namespace AESCryptoManager.App;

/// <summary>Small conversions used by x:Bind in the pages.</summary>
public static class Ui
{
    public static InfoBarSeverity Severity(bool isError) => isError ? InfoBarSeverity.Error : InfoBarSeverity.Success;

    public static string KeyLabel(string keyName) => $"Key: {keyName}";

    public static string InUseLabel(string keyName) => $"In use: \"{keyName}\"";

    public static string ResultGlyph(bool succeeded) => succeeded ? "" : "";
}
