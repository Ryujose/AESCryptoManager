using System.Security.Cryptography;

namespace AESCryptoManager.Internal;

/// <summary>
/// Memory for a buffer of equal-sized chunk slots, seen as one run of bytes: slot <c>i</c> starts at byte
/// <c>i * slotSize</c>. It is stored in segments of a few slots each, so it can be bigger than the largest array,
/// and a segment is allocated only when data first reaches it, so a huge buffer costs only what the data needs.
/// Slots never straddle segments.
/// </summary>
/// <remarks>
/// Segments are allocated by <see cref="SpaceAt"/> and <see cref="Reserve"/> on one thread. <see cref="Slot"/> and
/// <see cref="PieceAt"/> never allocate, so threads may use them at the same time on allocated slots.
/// </remarks>
internal sealed class ChunkSlots
{
    private readonly List<byte[]> _segments = [];
    private readonly int _slotSize;
    private readonly long _capacity;
    private readonly int _slotsPerSegment;

    internal ChunkSlots(int slotSize, long capacity, int slotsPerSegment)
    {
        _slotSize = slotSize;
        _capacity = capacity;
        _slotsPerSegment = (int)Math.Min(capacity, slotsPerSegment);
    }

    /// <summary>The size of the whole buffer, in bytes.</summary>
    internal long Length => _capacity * _slotSize;

    private long SegmentLength => (long)_slotsPerSegment * _slotSize;

    /// <summary>The free room from byte <paramref name="position"/> to the end of its segment, allocating it if needed.</summary>
    internal ArraySegment<byte> SpaceAt(long position)
    {
        long index = position / SegmentLength;
        byte[] segment = Allocate(index);
        int offset = (int)(position - (index * SegmentLength));
        return new ArraySegment<byte>(segment, offset, segment.Length - offset);
    }

    /// <summary>Allocates the segments that hold slots 0 to <paramref name="slots"/> - 1.</summary>
    internal void Reserve(long slots)
    {
        if (slots > 0)
        {
            Allocate((slots - 1) / _slotsPerSegment);
        }
    }

    /// <summary>One whole slot; it must be allocated.</summary>
    internal Span<byte> Slot(long slot)
    {
        byte[] segment = _segments[(int)(slot / _slotsPerSegment)];
        return segment.AsSpan((int)(slot % _slotsPerSegment) * _slotSize, _slotSize);
    }

    /// <summary>
    /// The bytes from <paramref name="position"/> up to <paramref name="maxLength"/> or the end of its segment,
    /// whichever comes first; they must be allocated.
    /// </summary>
    internal ArraySegment<byte> PieceAt(long position, long maxLength)
    {
        long index = position / SegmentLength;
        byte[] segment = _segments[(int)index];
        int offset = (int)(position - (index * SegmentLength));
        return new ArraySegment<byte>(segment, offset, (int)Math.Min(segment.Length - offset, maxLength));
    }

    /// <summary>Zeroes every allocated byte.</summary>
    internal void Wipe()
    {
        foreach (byte[] segment in _segments)
        {
            CryptographicOperations.ZeroMemory(segment);
        }
    }

    private byte[] Allocate(long index)
    {
        while (_segments.Count <= index)
        {
            long firstSlot = (long)_segments.Count * _slotsPerSegment;
            int slots = (int)Math.Min(_slotsPerSegment, _capacity - firstSlot);
            _segments.Add(new byte[slots * _slotSize]);
        }

        return _segments[(int)index];
    }
}
