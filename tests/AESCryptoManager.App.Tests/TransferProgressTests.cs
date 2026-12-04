using AESCryptoManager.App.ViewModels;

namespace AESCryptoManager.App.Tests;

[TestClass]
public sealed class TransferProgressTests
{
    private const long MB = 1024 * 1024;
    private const long GB = 1024 * MB;

    private readonly ManualClock _clock = new();
    private readonly StreamingOptions _options = new(16 * MB, 24);

    [TestMethod]
    public async Task Text_ShowsPercent_Bytes_Speed_AndTimeLeft()
    {
        var progress = new TransferProgress(_clock);
        var finish = new TaskCompletionSource();
        Task tracking = progress.TrackAsync(2 * GB, _options, () => finish.Task);
        IProgress<long> reporter = progress.Reporter();

        Assert.AreEqual("0% · 0 Bytes of 2 GB · 16 MB buffer, 24 threads · estimating time left…", progress.Text);

        _clock.Advance(TimeSpan.FromSeconds(0.5));
        reporter.Report(100 * MB);
        progress.Refresh();
        Assert.AreEqual("4% · 100 MB of 2 GB · 16 MB buffer, 24 threads · estimating time left…", progress.Text, "No estimate within the first second.");

        _clock.Advance(TimeSpan.FromSeconds(1.5));
        reporter.Report(GB);
        progress.Refresh();
        Assert.AreEqual(50.0, progress.Percent);
        Assert.AreEqual("50% · 1 GB of 2 GB · 512 MB/s · 16 MB buffer, 24 threads · about 2 s left", progress.Text);

        _clock.Advance(TimeSpan.FromSeconds(2));
        reporter.Report((long)(1.95 * GB));
        progress.Refresh();
        Assert.AreEqual("97% · 1.95 GB of 2 GB · 499 MB/s · 16 MB buffer, 24 threads · about 1 s left", progress.Text, "Rounded down: 100% means done.");

        reporter.Report(2 * GB);
        finish.SetResult();
        await tracking;
        Assert.AreEqual("100% · 2 GB of 2 GB · 512 MB/s · 16 MB buffer, 24 threads", progress.Text);
    }

    // The speed is shown next to what produced it: the buffer, and the threads that can work on it at once.
    [TestMethod]
    public void TheSettingInUse_ShowsTheBufferAndItsThreads()
    {
        Assert.AreEqual("64 KB buffer, 1 thread", TransferProgress.DescribeSetting(new StreamingOptions(64 * 1024, 24)), "One chunk, one thread.");
        Assert.AreEqual("1 MB buffer, 16 threads", TransferProgress.DescribeSetting(new StreamingOptions(MB, 24)), "16 chunks.");
        Assert.AreEqual("16 MB buffer, 8 threads", TransferProgress.DescribeSetting(new StreamingOptions(16 * MB, 8)), "At most one per core.");
        Assert.AreEqual("256 TB buffer, 24 threads", TransferProgress.DescribeSetting(new StreamingOptions(StreamingOptions.MaximumBufferSize, 24)));
    }

    [TestMethod]
    public void TimeLeft_IsPreciseWhenShort_AndRoundedUpWhenLong()
    {
        Assert.AreEqual("1 s", TransferProgress.FormatDuration(0.2));
        Assert.AreEqual("45 s", TransferProgress.FormatDuration(44.1));
        Assert.AreEqual("1 min", TransferProgress.FormatDuration(59.5));
        Assert.AreEqual("3 min 20 s", TransferProgress.FormatDuration(200));
        Assert.AreEqual("10 min", TransferProgress.FormatDuration(600));
        Assert.AreEqual("1 h 5 min", TransferProgress.FormatDuration(3_870));
        Assert.AreEqual("2 h", TransferProgress.FormatDuration(7_200));
    }

    [TestMethod]
    public void Sizes_AreRoundedForReading()
    {
        Assert.AreEqual("512 Bytes", ByteSizes.Approximate(512));
        Assert.AreEqual("1.5 KB", ByteSizes.Approximate(1536));
        Assert.AreEqual("850 MB", ByteSizes.Approximate(850.4 * MB));
        Assert.AreEqual("1.24 GB", ByteSizes.Approximate(1.24 * GB));
        Assert.AreEqual("2.95 GB", ByteSizes.Approximate(2.95 * GB));
        Assert.AreEqual("31.9 GB", ByteSizes.Approximate(31.9 * GB));
        Assert.AreEqual("256 TB", ByteSizes.Approximate(256.0 * 1024 * GB));
    }

    // Quick operations never flash the panel; longer ones show it until they end, whatever the outcome.
    [TestMethod]
    public async Task OnlyOperationsLongerThanAMoment_ShowProgress()
    {
        var progress = new TransferProgress();
        var shown = new List<bool>();
        progress.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(TransferProgress.IsVisible))
            {
                shown.Add(progress.IsVisible);
            }
        };

        await progress.TrackAsync(100, StreamingOptions.Default, () => Task.CompletedTask);
        Assert.AreEqual(0, shown.Count, "A quick operation never shows progress.");

        var finish = new TaskCompletionSource();
        progress.Detail = "File 2 of 2: b.bin";
        Task tracking = progress.TrackAsync(100, StreamingOptions.Default, () => finish.Task);
        progress.Reporter(offset: 40).Report(10);
        await WaitUntil(() => progress.IsVisible && progress.Percent == 50);
        Assert.AreEqual("File 2 of 2: b.bin", progress.Detail);

        finish.SetResult();
        await tracking;
        CollectionAssert.AreEqual(new[] { true, false }, shown);
        Assert.AreEqual(string.Empty, progress.Detail);

        await Assert.ThrowsExactlyAsync<IOException>(() => progress.TrackAsync(10, StreamingOptions.Default, () => Task.FromException(new IOException("disk"))));
        Assert.IsFalse(progress.IsVisible);
    }

    [TestMethod]
    public async Task RunningOutOfMemory_SuggestsASmallerBuffer()
    {
        var page = new FailingPage(new OutOfMemoryException());
        await page.RunAsync();

        Assert.IsTrue(page.IsError);
        Assert.AreEqual("There isn't enough memory for this. Choose a smaller memory buffer and try again.", page.Status);
        Assert.IsFalse(page.IsBusy);
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        for (int i = 0; i < 200 && !condition(); i++)
        {
            await Task.Delay(25);
        }

        Assert.IsTrue(condition(), "Timed out waiting.");
    }

    private sealed class FailingPage(Exception exception) : PageViewModel
    {
        public Task RunAsync() => RunAsync(() => Task.FromException<string>(exception));
    }

    /// <summary>A clock that moves only when told to; its timers are the system's.</summary>
    private sealed class ManualClock : TimeProvider
    {
        private long _ticks;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Interlocked.Read(ref _ticks);

        public void Advance(TimeSpan time) => Interlocked.Add(ref _ticks, time.Ticks);
    }
}
