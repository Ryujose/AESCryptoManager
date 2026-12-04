using System.Collections.ObjectModel;
using System.Globalization;
using AESCryptoManager.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>One size in the memory buffer's preset list.</summary>
public sealed class BufferPreset(int bytes, bool isCustom)
{
    public int Bytes { get; } = bytes;

    /// <summary>Added by the user (and removable), as opposed to built in.</summary>
    public bool IsCustom { get; } = isCustom;

    public string Label =>
        MemoryBufferViewModel.Format(Bytes)
        + (IsCustom ? "  (yours)" : Bytes == MemoryBufferViewModel.DefaultBufferSize ? "  (default)" : string.Empty);
}

/// <summary>
/// The memory buffer shared by the Files, Batch and Log pages: how much of a file is held in memory at once.
/// Its 64 KB chunks are encrypted on every core at the same time, memory use stays at about twice the buffer
/// whatever the file size, and the encrypted bytes are the same with any setting. The size and the presets the
/// user adds are remembered between runs. Sizes use 1 KB = 1024 bytes, like Windows Explorer.
/// </summary>
public sealed partial class MemoryBufferViewModel : ObservableObject
{
    public const int DefaultBufferSize = 16 * Mebi;

    internal const string SizeSetting = "MemoryBufferSize";
    internal const string PresetsSetting = "MemoryBufferPresets";

    private const int Kibi = 1024;
    private const int Mebi = 1024 * Kibi;
    private const int Gibi = 1024 * Mebi;
    private const int Chunk = StreamingOptions.MinimumBufferSize;

    private static readonly int[] BuiltInSizes = [64 * Kibi, Mebi, 16 * Mebi, 64 * Mebi, 256 * Mebi, Gibi];
    private static readonly long[] UnitSizes = [1, Kibi, Mebi, Gibi];
    private static readonly string[] UnitNames = ["Bytes", "KB", "MB", "GB"];

    private readonly ISettingsStore _settings;
    private readonly int _processorCount;
    private bool _syncing;
    private double _requestedBytes;

    /// <param name="settings">Where the size and the user's presets are remembered.</param>
    /// <param name="processorCount">How many threads may process chunks; all cores if null.</param>
    public MemoryBufferViewModel(ISettingsStore settings, int? processorCount = null)
    {
        _settings = settings;
        _processorCount = Math.Max(1, processorCount ?? Environment.ProcessorCount);
        ValidationMessage = string.Empty;

        var custom = new HashSet<int>(LoadCustomPresets());
        foreach (int size in BuiltInSizes.Concat(custom).Distinct().Order())
        {
            Presets.Add(new BufferPreset(size, custom.Contains(size)));
        }

        ShowSize(TryParseSize(_settings.Get(SizeSetting)) ?? DefaultBufferSize, save: false);
    }

    public IReadOnlyList<string> Units { get; } = UnitNames;

    public ObservableCollection<BufferPreset> Presets { get; } = [];

    /// <summary>The number typed by the user, in <see cref="UnitIndex"/> units. NaN when the box is empty.</summary>
    [ObservableProperty]
    public partial double Amount { get; set; }

    /// <summary>0 Bytes, 1 KB, 2 MB, 3 GB.</summary>
    [ObservableProperty]
    public partial int UnitIndex { get; set; }

    /// <summary>The preset matching the current size, or -1.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RemovePresetCommand))]
    public partial int SelectedPresetIndex { get; set; }

    /// <summary>The size in use, in bytes: always a whole number of 64 KB chunks, from 64 KB to 1 GB.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Header), nameof(Summary))]
    [NotifyCanExecuteChangedFor(nameof(AddPresetCommand))]
    public partial int BufferSize { get; private set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasValidationMessage))]
    public partial string ValidationMessage { get; private set; }

    public bool HasValidationMessage => ValidationMessage.Length > 0;

    /// <summary>Threads that work at once: one per 64 KB chunk in the buffer, at most one per core.</summary>
    public int Threads => Math.Min(_processorCount, BufferSize / Chunk);

    public string Header => $"Memory buffer: {Format(BufferSize)}";

    public string Summary =>
        $"Holds {Format(BufferSize)} of a file in memory at a time"
        + (_requestedBytes != BufferSize ? " (rounded up to whole 64 KB chunks)" : string.Empty)
        + $", encrypted on {Threads} thread{(Threads == 1 ? string.Empty : "s")}. Uses about {Format(2L * BufferSize)} of memory, whatever the file size.";

    /// <summary>The options for one operation, with the current size and all cores.</summary>
    public StreamingOptions CreateOptions() => new(BufferSize, _processorCount);

    /// <summary>Sizes as the app shows them: the largest unit that divides the size exactly, e.g. "16 MB" or "1536 KB".</summary>
    public static string Format(long bytes)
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

    partial void OnAmountChanged(double value) => ApplyInput();

    partial void OnUnitIndexChanged(int value) => ApplyInput();

    partial void OnSelectedPresetIndexChanged(int value)
    {
        if (!_syncing && value >= 0 && value < Presets.Count)
        {
            ShowSize(Presets[value].Bytes, save: true);
        }
    }

    [RelayCommand(CanExecute = nameof(CanAddPreset))]
    private void AddPreset()
    {
        int index = Presets.TakeWhile(preset => preset.Bytes < BufferSize).Count();
        Presets.Insert(index, new BufferPreset(BufferSize, isCustom: true));
        SavePresets();
        SelectMatchingPreset();
        AddPresetCommand.NotifyCanExecuteChanged();
    }

    private bool CanAddPreset() => Presets.All(preset => preset.Bytes != BufferSize);

    [RelayCommand(CanExecute = nameof(CanRemovePreset))]
    private void RemovePreset()
    {
        Presets.RemoveAt(SelectedPresetIndex);
        SavePresets();
        SelectMatchingPreset();
        AddPresetCommand.NotifyCanExecuteChanged();
    }

    private bool CanRemovePreset() => SelectedPresetIndex >= 0 && SelectedPresetIndex < Presets.Count && Presets[SelectedPresetIndex].IsCustom;

    // The user typed a number or picked a unit: use it if it's in range, rounded up to whole chunks.
    private void ApplyInput()
    {
        if (_syncing)
        {
            return;
        }

        double bytes = UnitIndex >= 0 && UnitIndex < UnitSizes.Length ? Amount * UnitSizes[UnitIndex] : double.NaN;
        if (double.IsNaN(bytes) || bytes < StreamingOptions.MinimumBufferSize || bytes > StreamingOptions.MaximumBufferSize)
        {
            ValidationMessage = "Choose a size from 64 KB to 1 GB.";
            return;
        }

        ValidationMessage = string.Empty;
        _requestedBytes = bytes;
        BufferSize = (int)(Math.Ceiling(bytes / Chunk) * Chunk);
        OnPropertyChanged(nameof(Summary));
        SelectMatchingPreset();
        _settings.Set(SizeSetting, BufferSize.ToString(CultureInfo.InvariantCulture));
    }

    // Shows a valid size in the number box with the largest unit that holds it exactly.
    private void ShowSize(int bytes, bool save)
    {
        int unit = UnitSizes.Length - 1;
        while (unit > 0 && bytes % UnitSizes[unit] != 0)
        {
            unit--;
        }

        _syncing = true;
        try
        {
            UnitIndex = unit;
            Amount = bytes / UnitSizes[unit];
        }
        finally
        {
            _syncing = false;
        }

        ValidationMessage = string.Empty;
        _requestedBytes = bytes;
        BufferSize = bytes;
        OnPropertyChanged(nameof(Summary));
        SelectMatchingPreset();
        if (save)
        {
            _settings.Set(SizeSetting, bytes.ToString(CultureInfo.InvariantCulture));
        }
    }

    private void SelectMatchingPreset()
    {
        _syncing = true;
        try
        {
            SelectedPresetIndex = Presets.ToList().FindIndex(preset => preset.Bytes == BufferSize);
        }
        finally
        {
            _syncing = false;
        }
    }

    private IEnumerable<int> LoadCustomPresets() =>
        (_settings.Get(PresetsSetting) ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries)
            .Select(TryParseSize)
            .OfType<int>()
            .Where(size => !BuiltInSizes.Contains(size));

    private void SavePresets() =>
        _settings.Set(PresetsSetting, string.Join(';', Presets.Where(preset => preset.IsCustom).Select(preset => preset.Bytes.ToString(CultureInfo.InvariantCulture))));

    // Saved values are trusted only if they are sizes this app could have saved.
    private static int? TryParseSize(string? text) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int size)
        && size >= StreamingOptions.MinimumBufferSize && size <= StreamingOptions.MaximumBufferSize && size % Chunk == 0
            ? size
            : null;
}
