using System.Collections.ObjectModel;
using System.Globalization;
using AESCryptoManager.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>Values page: encrypt typed values (for example test data for the game) and decrypt them back.</summary>
public sealed partial class ValuesViewModel : PageViewModel
{
    private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;

    private readonly KeySession _keys;

    public ValuesViewModel(KeySession keys)
    {
        _keys = keys;
        ValueText = string.Empty;
        EncryptedText = string.Empty;
        SelectedTypeIndex = 0;
    }

    /// <summary>The supported types, in the order of <see cref="ValueKind"/>.</summary>
    /// <remarks>A concrete type because XAML binds to it (see <see cref="ByteSizes.UnitNames"/>).</remarks>
    public ReadOnlyCollection<string> TypeNames { get; } =
        Array.AsReadOnly<string>(["int", "long", "double", "decimal", "bool", "char", "byte", "DateTime", "byte[] (Base64)"]);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FormatHint))]
    public partial int SelectedTypeIndex { get; set; }

    [ObservableProperty]
    public partial string ValueText { get; set; }

    /// <summary>The encrypted value, as Base64.</summary>
    [ObservableProperty]
    public partial string EncryptedText { get; set; }

    public string FormatHint => SelectedKind switch
    {
        ValueKind.Double or ValueKind.Decimal => "Use a dot as the decimal separator, for example 3.14.",
        ValueKind.Boolean => "true or false.",
        ValueKind.Char => "Exactly one character.",
        ValueKind.DateTime => "ISO 8601, for example 2026-12-04T10:30:00Z (UTC) or 2026-12-04T10:30:00 (no time zone).",
        ValueKind.ByteArray => "The bytes as Base64.",
        _ => "A whole number, for example 42.",
    };

    private ValueKind SelectedKind => (ValueKind)SelectedTypeIndex;

    [RelayCommand]
    private Task EncryptAsync() => RunAsync(() =>
    {
        ValueKind kind = SelectedKind;
        string text = ValueText.Trim();
        byte[] sealedData = kind switch
        {
            ValueKind.Int32 => Seal(crypto => crypto.EncryptValue(Parse(text, s => int.Parse(s, NumberStyles.Integer, Invariant)))),
            ValueKind.Int64 => Seal(crypto => crypto.EncryptValue(Parse(text, s => long.Parse(s, NumberStyles.Integer, Invariant)))),
            ValueKind.Double => Seal(crypto => crypto.EncryptValue(Parse(text, s => double.Parse(s, NumberStyles.Float, Invariant)))),
            ValueKind.Decimal => Seal(crypto => crypto.EncryptValue(Parse(text, s => decimal.Parse(s, NumberStyles.Number, Invariant)))),
            ValueKind.Boolean => Seal(crypto => crypto.EncryptValue(Parse(text, bool.Parse))),
            ValueKind.Char => Seal(crypto => crypto.EncryptValue(text.Length == 1 ? text[0] : throw Invalid())),
            ValueKind.Byte => Seal(crypto => crypto.EncryptValue(Parse(text, s => byte.Parse(s, NumberStyles.Integer, Invariant)))),
            ValueKind.DateTime => Seal(crypto => crypto.EncryptValue(Parse(text, s => DateTime.Parse(s, Invariant, DateTimeStyles.RoundtripKind)))),
            _ => Seal(crypto => crypto.EncryptValue(DecodeBase64(text))),
        };

        EncryptedText = Convert.ToBase64String(sealedData);
        return Task.FromResult($"Encrypted the {TypeNames[SelectedTypeIndex]} with key \"{_keys.ActiveKeyName}\".");
    });

    [RelayCommand]
    private Task DecryptAsync() => RunAsync(() =>
    {
        byte[] sealedData = DecodeBase64(EncryptedText);
        ValueText = _keys.Use(crypto => SelectedKind switch
        {
            ValueKind.Int32 => crypto.DecryptInt32(sealedData).ToString(Invariant),
            ValueKind.Int64 => crypto.DecryptInt64(sealedData).ToString(Invariant),
            ValueKind.Double => crypto.DecryptDouble(sealedData).ToString("R", Invariant),
            ValueKind.Decimal => crypto.DecryptDecimal(sealedData).ToString(Invariant),
            ValueKind.Boolean => crypto.DecryptBoolean(sealedData) ? "true" : "false",
            ValueKind.Char => crypto.DecryptChar(sealedData).ToString(),
            ValueKind.Byte => crypto.DecryptByte(sealedData).ToString(Invariant),
            ValueKind.DateTime => crypto.DecryptDateTime(sealedData).ToString("o", Invariant),
            _ => Convert.ToBase64String(crypto.DecryptByteArray(sealedData)),
        });
        return Task.FromResult($"Decrypted the {TypeNames[SelectedTypeIndex]}.");
    });

    private byte[] Seal(Func<CryptoManager, byte[]> encrypt) => _keys.Use(encrypt);

    private T Parse<T>(string text, Func<string, T> parse)
    {
        try
        {
            return parse(text);
        }
        catch (FormatException)
        {
            throw Invalid();
        }
        catch (OverflowException)
        {
            throw Invalid();
        }
    }

    private InputException Invalid() => new($"That isn't a valid {TypeNames[SelectedTypeIndex]}. {FormatHint}");

    private enum ValueKind
    {
        Int32,
        Int64,
        Double,
        Decimal,
        Boolean,
        Char,
        Byte,
        DateTime,
        ByteArray,
    }
}
