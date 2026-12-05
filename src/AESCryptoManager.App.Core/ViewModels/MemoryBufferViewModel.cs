using System.Collections.ObjectModel;
using System.Globalization;
using AESCryptoManager.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AESCryptoManager.App.ViewModels;

/// <summary>One size in the memory buffer's preset list.</summary>
public sealed class BufferPreset(long bytes, bool isCustom)
{
    public long Bytes { get; } = bytes;

    /// <summary>Added by the user (and removable), as opposed to built in.</summary>
    public bool IsCustom { get; } = isCustom;

    public string Label =>
        ByteSizes.Exact(Bytes)
        + (IsCustom ? "  (yours)" : Bytes == MemoryBufferViewModel.DefaultBufferSize ? "  (default)" : string.Empty);

    /// <summary>The label: what screen readers announce for the item in the preset list.</summary>
    public override string ToString() => Label;
}

/// <summary>
/// The memory buffer shared by the Files, Batch and Log pages: how much of a file is held in memory at once. Any
/// size from 64 KB works, in whole 64 KB chunks (the unit of the encrypted format: each chunk must be whole in memory
/// so it can be checked before any of it is released), up to 256 TB, the most one file can hold. A typed size that
/// can't be used as is (below 64 KB, not whole chunks, above 256 TB) is replaced in the box by the size used, with
/// <see cref="SizeNote"/> saying why. Memory is taken only as data arrives, so it never exceeds about twice the
/// buffer or twice the file, whichever is smaller; a size beyond this PC's memory gets a warning, not a refusal.
/// The 64 KB chunks are encrypted on every core at the same time, and the encrypted bytes are the same with any
/// setting. The size and the presets the user adds are remembered between runs.
/// </summary>
public sealed partial class MemoryBufferViewModel : ObservableObject
{
    public const long DefaultBufferSize = 16 * Mebi;

    internal const string SizeSetting = "MemoryBufferSize";
    internal const string PresetsSetting = "MemoryBufferPresets";

    private const long Kibi = 1024;
    private const long Mebi = 1024 * Kibi;
    private const long Gibi = 1024 * Mebi;
    private const int Chunk = StreamingOptions.MinimumBufferSize;
    private const long Largest = StreamingOptions.MaximumBufferSize;

    private static readonly long[] BuiltInSizes = [64 * Kibi, Mebi, 16 * Mebi, 64 * Mebi, 256 * Mebi, Gibi];

    private readonly ISettingsStore _settings;
    private readonly int _processorCount;
    private readonly long _physicalMemory;
    private bool _syncing;

    /// <param name="settings">Where the size and the user's presets are remembered.</param>
    /// <param name="processorCount">How many threads may process chunks; all cores if null.</param>
    /// <param name="physicalMemory">This PC's memory in bytes, for the warning; measured if null.</param>
    public MemoryBufferViewModel(ISettingsStore settings, int? processorCount = null, long? physicalMemory = null)
    {
        _settings = settings;
        _processorCount = Math.Max(1, processorCount ?? Environment.ProcessorCount);
        _physicalMemory = physicalMemory ?? GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
        ValidationMessage = string.Empty;
        SizeNote = string.Empty;

        var custom = new HashSet<long>(LoadCustomPresets());
        foreach (long size in BuiltInSizes.Concat(custom).Distinct().Order())
        {
            Presets.Add(new BufferPreset(size, custom.Contains(size)));
        }

        Use(TryParseSize(_settings.Get(SizeSetting)) ?? DefaultBufferSize, showInBox: true, note: string.Empty);
    }

    public ReadOnlyCollection<string> Units => ByteSizes.UnitNames;

    public ObservableCollection<BufferPreset> Presets { get; } = [];

    /// <summary>The number typed by the user, in <see cref="UnitIndex"/> units. NaN when the box is empty.</summary>
    [ObservableProperty]
    public partial double Amount { get; set; }

    /// <summary>0 Bytes, 1 KB, 2 MB, 3 GB, 4 TB.</summary>
    [ObservableProperty]
    public partial int UnitIndex { get; set; }

    /// <summary>The preset matching the current size, or -1.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RemovePresetCommand))]
    public partial int SelectedPresetIndex { get; set; }

    /// <summary>The size in use, in bytes: always a whole number of 64 KB chunks, from 64 KB to 256 TB.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Header), nameof(Summary), nameof(Threads), nameof(MemoryWarning), nameof(HasMemoryWarning))]
    [NotifyCanExecuteChangedFor(nameof(AddPresetCommand))]
    public partial long BufferSize { get; private set; }

    /// <summary>Shown when the box holds no size at all (empty, zero or negative).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasValidationMessage))]
    public partial string ValidationMessage { get; private set; }

    public bool HasValidationMessage => ValidationMessage.Length > 0;

    /// <summary>Why the size in use differs from the size typed (below 64 KB, not whole chunks, above 256 TB); empty otherwise.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSizeNote))]
    public partial string SizeNote { get; private set; }

    public bool HasSizeNote => SizeNote.Length > 0;

    /// <summary>Threads that work at once: one per 64 KB chunk in the buffer, at most one per core.</summary>
    public int Threads => ThreadsFor(BufferSize, _processorCount);

    public string Header => $"Memory buffer: {ByteSizes.Exact(BufferSize)}";

    public string Summary =>
        $"Holds up to {ByteSizes.Exact(BufferSize)} of a file in memory at a time, encrypted on {Threads} thread{(Threads == 1 ? string.Empty : "s")}. "
        + $"Uses up to about {ByteSizes.Exact(2 * BufferSize)} of memory, and never more than about twice the file.";

    /// <summary>A warning when the buffer could need more memory than this PC has; empty otherwise.</summary>
    public string MemoryWarning =>
        2 * BufferSize > _physicalMemory
            ? $"Files this big could need more than this PC's {ByteSizes.Approximate(_physicalMemory)} of memory: Windows then uses the disk instead, which is much slower, and the operation stops with a message if even that runs out."
            : string.Empty;

    public bool HasMemoryWarning => MemoryWarning.Length > 0;

    /// <summary>Threads that work at once on a buffer: one per 64 KB chunk in it, at most <paramref name="maxThreads"/>.</summary>
    public static int ThreadsFor(long bufferSize, int maxThreads) => (int)Math.Min(maxThreads, bufferSize / Chunk);

    /// <summary>The options for one operation, with the current size and all cores.</summary>
    public StreamingOptions CreateOptions() => new(BufferSize, _processorCount);

    partial void OnAmountChanged(double value) => ApplyInput();

    partial void OnUnitIndexChanged(int value) => ApplyInput();

    partial void OnSelectedPresetIndexChanged(int value)
    {
        if (!_syncing && value >= 0 && value < Presets.Count)
        {
            Use(Presets[value].Bytes, showInBox: true, note: string.Empty);
            Save();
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

    // The user typed a number or picked a unit. A size that can't be used as is becomes the nearest one that can,
    // shown in the box so what is shown is what is used, with a note saying why.
    private void ApplyInput()
    {
        if (_syncing)
        {
            return;
        }

        double bytes = UnitIndex >= 0 && UnitIndex < ByteSizes.UnitBytes.Count ? Amount * ByteSizes.UnitBytes[UnitIndex] : double.NaN;
        if (double.IsNaN(bytes) || bytes <= 0)
        {
            ValidationMessage = "Type a size, for example 16 MB.";
            return;
        }

        if (bytes < Chunk)
        {
            Use(Chunk, showInBox: true, keepUnit: true, note: "64 KB is the smallest buffer: encrypted files are made of 64 KB chunks, and each chunk must be whole in memory so it can be checked before any of it is released.");
        }
        else if (bytes > Largest)
        {
            Use(Largest, showInBox: true, keepUnit: true, note: "256 TB is the largest buffer: it's the most one encrypted file can hold, so the whole file always fits.");
        }
        else
        {
            long size = (long)Math.Ceiling(bytes / Chunk) * Chunk;
            bool rounded = size != bytes;
            Use(size, showInBox: rounded, keepUnit: true, note: rounded ? $"Rounded up to {ByteSizes.Exact(size)}: the buffer holds whole 64 KB chunks." : string.Empty);
        }

        Save();
    }

    /// <summary>
    /// Makes <paramref name="bytes"/> the size in use. If it is shown in the box, it keeps the user's unit when the size
    /// is at least one of it (so the next number typed means what the user expects), and otherwise uses the largest
    /// unit that holds it exactly.
    /// </summary>
    private void Use(long bytes, bool showInBox, string note, bool keepUnit = false)
    {
        if (showInBox)
        {
            int unit = ByteSizes.UnitBytes.Count - 1;
            while (unit > 0 && bytes % ByteSizes.UnitBytes[unit] != 0)
            {
                unit--;
            }

            if (keepUnit && UnitIndex >= 0 && UnitIndex < ByteSizes.UnitBytes.Count && bytes >= ByteSizes.UnitBytes[UnitIndex])
            {
                unit = UnitIndex;
            }

            _syncing = true;
            try
            {
                UnitIndex = unit;
                Amount = (double)bytes / ByteSizes.UnitBytes[unit];
            }
            finally
            {
                _syncing = false;
            }
        }

        ValidationMessage = string.Empty;
        SizeNote = note;
        BufferSize = bytes;
        SelectMatchingPreset();
    }

    private void Save() => _settings.Set(SizeSetting, BufferSize.ToString(CultureInfo.InvariantCulture));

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

    private IEnumerable<long> LoadCustomPresets() =>
        (_settings.Get(PresetsSetting) ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries)
            .Select(TryParseSize)
            .OfType<long>()
            .Where(size => !BuiltInSizes.Contains(size));

    private void SavePresets() =>
        _settings.Set(PresetsSetting, string.Join(';', Presets.Where(preset => preset.IsCustom).Select(preset => preset.Bytes.ToString(CultureInfo.InvariantCulture))));

    // Saved values are trusted only if they are sizes this app could have saved.
    private static long? TryParseSize(string? text) =>
        long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long size)
        && size >= Chunk && size <= Largest && size % Chunk == 0
            ? size
            : null;
}
