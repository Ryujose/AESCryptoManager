namespace AESCryptoManager.Internal;

internal static class StreamIO
{
    /// <summary>Reads until <paramref name="count"/> bytes are read or the stream ends; returns the bytes read.</summary>
    internal static int ReadFully(Stream stream, byte[] buffer, int offset, int count)
    {
        int total = 0;
        while (total < count)
        {
            int read = stream.Read(buffer, offset + total, count - total);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    internal static int ReadFully(Stream stream, byte[] buffer) => ReadFully(stream, buffer, 0, buffer.Length);

    internal static async Task<int> ReadFullyAsync(Stream stream, byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        int total = 0;
        while (total < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset + total, count - total), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    internal static Task<int> ReadFullyAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken) =>
        ReadFullyAsync(stream, buffer, 0, buffer.Length, cancellationToken);
}
