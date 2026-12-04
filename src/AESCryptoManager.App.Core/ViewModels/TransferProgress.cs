using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AESCryptoManager.App.ViewModels;

/// <summary>
/// Progress of a file operation on the Files, Batch and Log pages: percent, bytes, speed, the memory buffer and threads
/// in use (taken from the very options the operation runs with), and time left. The library
/// reports bytes from whichever thread does the work; they are only stored here, and <see cref="TrackAsync"/> reads
/// them a few times a second on the page's own thread, so a fast operation never floods the UI. It appears only for
/// operations that take more than a moment, so quick ones don't flicker.
/// </summary>
public sealed partial class TransferProgress : ObservableObject
{
    internal static readonly TimeSpan RefreshInterval = TimeSpan.FromMilliseconds(250);

    // The speed, and so the time left, needs a second of data before it means anything.
    private static readonly TimeSpan EstimateAfter = TimeSpan.FromSeconds(1);

    private readonly TimeProvider _time;
    private long _totalBytes;
    private long _doneBytes;
    private long _startTimestamp;
    private string _settingInUse = string.Empty;

    /// <param name="time">The clock; the system clock if null.</param>
    public TransferProgress(TimeProvider? time = null)
    {
        _time = time ?? TimeProvider.System;
        Text = string.Empty;
        Detail = string.Empty;
    }

    /// <summary>True while an operation that has taken more than a moment is running.</summary>
    [ObservableProperty]
    public partial bool IsVisible { get; private set; }

    /// <summary>From 0 to 100.</summary>
    [ObservableProperty]
    public partial double Percent { get; private set; }

    /// <summary>For example "45% · 1.2 GB of 2.7 GB · 850 MB/s · 16 MB buffer, 24 threads · about 2 min left".</summary>
    [ObservableProperty]
    public partial string Text { get; private set; }

    /// <summary>What is being processed, for example "File 3 of 12: video.mp4"; empty if there's nothing to add.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDetail))]
    public partial string Detail { get; set; }

    public bool HasDetail => Detail.Length > 0;

    /// <summary>
    /// Receives the bytes done by one item of the operation (a file of a batch), which starts
    /// <paramref name="offset"/> bytes into the total. Safe to call from any thread.
    /// </summary>
    public IProgress<long> Reporter(long offset = 0) => new ItemReporter(this, offset);

    /// <summary>Runs <paramref name="operation"/>, which reports through <see cref="Reporter"/>, and shows its progress.</summary>
    /// <param name="totalBytes">Everything the operation will process, in bytes.</param>
    /// <param name="options">The options the operation runs with, shown as its buffer and threads.</param>
    /// <param name="operation">The operation.</param>
    public async Task TrackAsync(long totalBytes, StreamingOptions options, Func<Task> operation)
    {
        _settingInUse = DescribeSetting(options);
        _totalBytes = Math.Max(0, totalBytes);
        Interlocked.Exchange(ref _doneBytes, 0);
        _startTimestamp = _time.GetTimestamp();
        Refresh();
        try
        {
            Task task = operation();
            while (!task.IsCompleted)
            {
                await Task.WhenAny(task, Task.Delay(RefreshInterval, _time));
                if (!task.IsCompleted)
                {
                    IsVisible = true;
                    Refresh();
                }
            }

            await task;
        }
        finally
        {
            Refresh();
            IsVisible = false;
            Detail = string.Empty;
        }
    }

    /// <summary>Updates the numbers from the bytes reported so far.</summary>
    internal void Refresh()
    {
        long total = _totalBytes;
        long done = Math.Clamp(Interlocked.Read(ref _doneBytes), 0, total);
        Percent = total == 0 ? 0 : 100.0 * done / total;

        // Rounded down, so 100% means done.
        string text = $"{Math.Floor(Percent).ToString(CultureInfo.InvariantCulture)}% · {ByteSizes.Approximate(done)} of {ByteSizes.Approximate(total)}";
        TimeSpan elapsed = _time.GetElapsedTime(_startTimestamp);
        if (elapsed >= EstimateAfter && done > 0)
        {
            // The speed next to the buffer and threads that produced it.
            double bytesPerSecond = done / elapsed.TotalSeconds;
            text += $" · {ByteSizes.Approximate(bytesPerSecond)}/s · {_settingInUse}";
            if (done < total)
            {
                text += $" · about {FormatDuration((total - done) / bytesPerSecond)} left";
            }
        }
        else
        {
            text += $" · {_settingInUse}";
            if (done < total)
            {
                text += " · estimating time left…";
            }
        }

        Text = text;
    }

    /// <summary>"16 MB buffer, 24 threads" or "64 KB buffer, 1 thread": the buffer and how many threads work on it at once.</summary>
    internal static string DescribeSetting(StreamingOptions options)
    {
        int threads = MemoryBufferViewModel.ThreadsFor(options.BufferSize, options.MaxDegreeOfParallelism);
        return $"{ByteSizes.Exact(options.BufferSize)} buffer, {threads} thread{(threads == 1 ? string.Empty : "s")}";
    }

    /// <summary>"45 s", "3 min 20 s", "12 min", "1 h 5 min": precise when short, rounded up when long.</summary>
    internal static string FormatDuration(double seconds)
    {
        long wholeSeconds = Math.Max(1, (long)Math.Ceiling(seconds));
        if (wholeSeconds < 60)
        {
            return $"{wholeSeconds} s";
        }

        if (wholeSeconds < 600)
        {
            return wholeSeconds % 60 == 0 ? $"{wholeSeconds / 60} min" : $"{wholeSeconds / 60} min {wholeSeconds % 60} s";
        }

        long minutes = (long)Math.Ceiling(seconds / 60);
        return minutes < 60 ? $"{minutes} min" : minutes % 60 == 0 ? $"{minutes / 60} h" : $"{minutes / 60} h {minutes % 60} min";
    }

    private sealed class ItemReporter(TransferProgress owner, long offset) : IProgress<long>
    {
        public void Report(long value) => Interlocked.Exchange(ref owner._doneBytes, offset + value);
    }
}
