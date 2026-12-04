namespace AESCryptoManager.Internal;

/// <summary>
/// Passes progress on to the caller's <see cref="IProgress{T}"/> about once per MiB and always with the final
/// value, so a small buffer doesn't flood a UI with reports. Used by one operation at a time.
/// </summary>
internal sealed class ProgressThrottle
{
    private const long Step = 1024 * 1024;

    private readonly IProgress<long> _target;
    private long _reported = -1;

    private ProgressThrottle(IProgress<long> target) => _target = target;

    internal static ProgressThrottle? For(IProgress<long>? target) => target is null ? null : new ProgressThrottle(target);

    /// <summary>Reports <paramref name="value"/> if it is the first, or at least a MiB past the last report.</summary>
    internal void Update(long value)
    {
        if (_reported < 0 || value - _reported >= Step)
        {
            Report(value);
        }
    }

    /// <summary>Reports the final value, unless it was just reported.</summary>
    internal void Complete(long value)
    {
        if (value != _reported)
        {
            Report(value);
        }
    }

    private void Report(long value)
    {
        _reported = value;
        _target.Report(value);
    }
}
