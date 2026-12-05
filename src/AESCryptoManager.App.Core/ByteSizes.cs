using System.Collections.ObjectModel;
using System.Globalization;

namespace AESCryptoManager.App;

/// <summary>Sizes as the app shows them, with 1 KB = 1024 bytes like Windows Explorer.</summary>
public static class ByteSizes
{
    private static readonly long[] UnitSizes = [1, 1L << 10, 1L << 20, 1L << 30, 1L << 40];

    /// <summary>The unit names, from Bytes to TB.</summary>
    /// <remarks>
    /// A concrete type because XAML binds to it: in the Native AOT app, C#/WinRT can only marshal lists whose
    /// type it sees at build time, not an interface filled by a collection expression.
    /// </remarks>
    public static ReadOnlyCollection<string> UnitNames { get; } = Array.AsReadOnly<string>(["Bytes", "KB", "MB", "GB", "TB"]);

    /// <summary>Bytes per unit, in the order of <see cref="UnitNames"/>.</summary>
    public static IReadOnlyList<long> UnitBytes => UnitSizes;

    /// <summary>The largest unit that divides the size exactly, e.g. "16 MB" or "1536 KB".</summary>
    public static string Exact(long bytes)
    {
        for (int unit = UnitSizes.Length - 1; unit > 0; unit--)
        {
            if (bytes >= UnitSizes[unit] && bytes % UnitSizes[unit] == 0)
            {
                return (bytes / UnitSizes[unit]).ToString(CultureInfo.InvariantCulture) + " " + UnitNames[unit];
            }
        }

        return bytes.ToString(CultureInfo.InvariantCulture) + " Bytes";
    }

    /// <summary>Rounded for reading, with about three significant digits: "2.95 GB", "31.9 GB", "850 MB", "512 Bytes".</summary>
    public static string Approximate(double bytes)
    {
        int unit = UnitSizes.Length - 1;
        while (unit > 0 && bytes < UnitSizes[unit])
        {
            unit--;
        }

        double value = bytes / UnitSizes[unit];
        string format = unit == 0 || value >= 100 ? "0" : value >= 10 ? "0.#" : "0.##";
        return value.ToString(format, CultureInfo.InvariantCulture) + " " + UnitNames[unit];
    }
}
