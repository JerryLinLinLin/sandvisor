using System.Numerics;
using System.Runtime.CompilerServices;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Bounded, power-of-2 circular deque providing O(1) indexed access, O(1) amortized enqueue/dequeue,
/// GC-safe slot clearing, and O(log N) sequence binary search under a single commit lock.
/// </summary>
internal sealed class RingDeque<T>
{
    private const int MaxSupportedCapacity = 1 << 30;

    private readonly int _maxCapacity;
    private readonly int _maxBufferLength;
    private T[] _buffer;
    private int _mask;
    private int _head;
    private int _count;

    public RingDeque(int maxCapacity, int initialCapacity = 64)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxCapacity);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxCapacity, MaxSupportedCapacity);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(initialCapacity);

        _maxCapacity = maxCapacity;
        _maxBufferLength = RoundUpPowerOfTwoClamped(maxCapacity);
        int startLength = Math.Min(_maxBufferLength, RoundUpPowerOfTwoClamped(initialCapacity));
        _buffer = new T[startLength];
        _mask = startLength - 1;
    }

    public int Count => _count;

    public int MaxCapacity => _maxCapacity;

    public double FillRatio => (double)_count / _maxCapacity;

    public T this[int index]
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            if ((uint)index >= (uint)_count)
            {
                throw new ArgumentOutOfRangeException(nameof(index));
            }

            return _buffer[(_head + index) & _mask];
        }
    }

    public T Peek()
    {
        if (_count == 0)
        {
            throw new InvalidOperationException("RingDeque is empty.");
        }

        return _buffer[_head];
    }

    public void Enqueue(T item) => _ = EnqueueEvicting(item);

    /// <summary>
    /// Appends <paramref name="item"/> to the tail of the deque. If the deque is already at
    /// <see cref="MaxCapacity"/>, evicts the oldest head element first and returns <see langword="true"/>.
    /// </summary>
    public bool EnqueueEvicting(T item)
    {
        bool evicted = false;
        if (_count == _maxCapacity)
        {
            if (RuntimeHelpers.IsReferenceOrContainsReferences<T>())
            {
                _buffer[_head] = default!;
            }

            _head = (_head + 1) & _mask;
            _count--;
            evicted = true;
        }
        else if (_count == _buffer.Length)
        {
            Grow();
        }

        _buffer[(_head + _count) & _mask] = item;
        _count++;
        return evicted;
    }

    public T Dequeue()
    {
        if (_count == 0)
        {
            throw new InvalidOperationException("RingDeque is empty.");
        }

        T value = _buffer[_head];
        if (RuntimeHelpers.IsReferenceOrContainsReferences<T>())
        {
            _buffer[_head] = default!;
        }

        _head = (_head + 1) & _mask;
        _count--;
        return value;
    }

    /// <summary>
    /// Removes up to <paramref name="count"/> items from the front of the deque and clears
    /// vacated reference slots for GC reclamation.
    /// </summary>
    public int TrimFront(int count)
    {
        if (count <= 0 || _count == 0)
        {
            return 0;
        }

        int removed = Math.Min(count, _count);
        if (RuntimeHelpers.IsReferenceOrContainsReferences<T>())
        {
            int firstSpan = Math.Min(removed, _buffer.Length - _head);
            Array.Clear(_buffer, _head, firstSpan);
            int remaining = removed - firstSpan;
            if (remaining > 0)
            {
                Array.Clear(_buffer, 0, remaining);
            }
        }

        _head = (_head + removed) & _mask;
        _count -= removed;
        if (_count == 0)
        {
            _head = 0;
        }

        return removed;
    }

    public void Clear()
    {
        if (_count == 0)
        {
            _head = 0;
            return;
        }

        if (RuntimeHelpers.IsReferenceOrContainsReferences<T>())
        {
            int firstSpan = Math.Min(_count, _buffer.Length - _head);
            Array.Clear(_buffer, _head, firstSpan);
            int remaining = _count - firstSpan;
            if (remaining > 0)
            {
                Array.Clear(_buffer, 0, remaining);
            }
        }

        _head = 0;
        _count = 0;
    }

    /// <summary>
    /// Returns the smallest logical index <c>i</c> in <c>[0, Count]</c> whose sequence is
    /// greater than or equal to <paramref name="minInclusiveSequence"/>, assuming elements
    /// are ordered by monotonically non-decreasing sequence numbers.
    /// </summary>
    public int LowerBoundBySequence(long minInclusiveSequence, Func<T, long> sequenceSelector)
    {
        ArgumentNullException.ThrowIfNull(sequenceSelector);

        if (_count == 0)
        {
            return 0;
        }

        if (sequenceSelector(_buffer[_head]) >= minInclusiveSequence)
        {
            return 0;
        }

        if (sequenceSelector(_buffer[(_head + _count - 1) & _mask]) < minInclusiveSequence)
        {
            return _count;
        }

        int low = 1;
        int high = _count - 1;
        while (low < high)
        {
            int mid = low + ((high - low) >> 1);
            if (sequenceSelector(_buffer[(_head + mid) & _mask]) < minInclusiveSequence)
            {
                low = mid + 1;
            }
            else
            {
                high = mid;
            }
        }

        return low;
    }

    /// <summary>
    /// Returns the smallest logical index <c>i</c> in <c>[0, Count]</c> whose sequence is
    /// strictly greater than <paramref name="maxInclusiveSequence"/>.
    /// </summary>
    public int UpperBoundBySequence(long maxInclusiveSequence, Func<T, long> sequenceSelector)
    {
        if (maxInclusiveSequence == long.MaxValue)
        {
            return _count;
        }

        return LowerBoundBySequence(maxInclusiveSequence + 1L, sequenceSelector);
    }

    private void Grow()
    {
        int nextLength = Math.Min(_maxBufferLength, _buffer.Length * 2);
        var nextBuffer = new T[nextLength];
        if (_count > 0)
        {
            int firstSpan = Math.Min(_count, _buffer.Length - _head);
            Array.Copy(_buffer, _head, nextBuffer, 0, firstSpan);
            int remaining = _count - firstSpan;
            if (remaining > 0)
            {
                Array.Copy(_buffer, 0, nextBuffer, firstSpan, remaining);
            }
        }

        _buffer = nextBuffer;
        _mask = nextLength - 1;
        _head = 0;
    }

    private static int RoundUpPowerOfTwoClamped(int value)
    {
        if (value <= 1)
        {
            return 1;
        }

        const uint MaxSignedPowerOfTwo = 1u << 30;
        uint rounded = BitOperations.RoundUpToPowerOf2((uint)value);
        return rounded > MaxSignedPowerOfTwo ? (int)MaxSignedPowerOfTwo : (int)rounded;
    }
}
