using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Compact 48-byte unmanaged record header stored directly inside an
/// <see cref="EtwUnmanagedRingBuffer"/> slot ahead of the raw ETW <c>UserData</c> payload.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct EtwRingRecordHeader
{
    public const int ExpectedByteSize = 48;
    public const uint WrapSentinel = 0xFFFF_FFFFu;

    public uint TotalRecordSize; // 8-byte aligned record length (48 + Align8(PayloadLength)) or WrapSentinel
    public uint ProcessId;
    public long TimeStamp;
    public ulong ProcessStartKey;
    public Guid ProviderId;
    public ushort EventId;
    public ushort PayloadLength;
    public byte Version;
    public byte PointerSize;
    public byte Opcode;
    public byte Flags;
}

/// <summary>
/// Lock-free, zero-allocation unmanaged Single-Producer Single-Consumer (SPSC) byte ring buffer
/// backed by 64-byte cache-line-aligned native memory. Designed for sub-250 ns writes inside native
/// ETW <c>EventRecordCallback</c> invocations and zero-copy span consumption on the Correlator thread.
/// </summary>
internal sealed unsafe class EtwUnmanagedRingBuffer : IDisposable
{
    public const int DefaultMaxPayloadBytes = 8_192;
    private const int AlignmentBytes = 64;

    [StructLayout(LayoutKind.Explicit, Size = AlignmentBytes)]
    private struct CacheLinePaddedLong
    {
        [FieldOffset(0)]
        public long Value;
    }

    private readonly int _capacity;
    private readonly long _mask;
    private readonly int _maxPayloadBytes;

    private byte* _buffer;
    private int _disposed;

    // Producer-owned cursors isolated on their own 64-byte cache lines to eliminate false sharing.
    private CacheLinePaddedLong _writePos;
    private CacheLinePaddedLong _cachedReadPos;
    private CacheLinePaddedLong _droppedCount;

    // Consumer-owned cursors isolated on their own 64-byte cache lines.
    private CacheLinePaddedLong _readPos;
    private CacheLinePaddedLong _cachedWritePos;

    static EtwUnmanagedRingBuffer()
    {
        if (sizeof(EtwRingRecordHeader) != EtwRingRecordHeader.ExpectedByteSize)
        {
            throw new InvalidOperationException(
                $"EtwRingRecordHeader size mismatch: {sizeof(EtwRingRecordHeader)} != {EtwRingRecordHeader.ExpectedByteSize}.");
        }
    }

    public EtwUnmanagedRingBuffer(int capacityBytes, int maxPayloadBytes = DefaultMaxPayloadBytes)
    {
        if (capacityBytes < 4096 || !BitOperations.IsPow2(capacityBytes))
        {
            throw new ArgumentOutOfRangeException(
                nameof(capacityBytes),
                "Ring buffer capacity must be a power of two >= 4096 bytes.");
        }

        if (maxPayloadBytes < 64 || maxPayloadBytes > capacityBytes / 4)
        {
            throw new ArgumentOutOfRangeException(nameof(maxPayloadBytes));
        }

        _capacity = capacityBytes;
        _mask = capacityBytes - 1;
        _maxPayloadBytes = maxPayloadBytes;
        _buffer = (byte*)NativeMemory.AlignedAlloc((nuint)capacityBytes, AlignmentBytes);
    }

    public int CapacityBytes => _capacity;

    public long DroppedCount => Volatile.Read(ref _droppedCount.Value);

    public long UsedBytes
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            long written = Volatile.Read(ref _writePos.Value);
            long read = Volatile.Read(ref _readPos.Value);
            long used = written - read;
            return used < 0 ? 0 : (used > _capacity ? _capacity : used);
        }
    }

    public double FillRatio => (double)UsedBytes / _capacity;

    public bool HasData
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => Volatile.Read(ref _writePos.Value) != Volatile.Read(ref _readPos.Value);
    }

    /// <summary>
    /// Enqueues a single ETW event record header plus raw <c>UserData</c> bytes with zero locks
    /// and zero managed allocations. Must be called by at most one producer thread at a time.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool TryEnqueue(
        in Guid providerId,
        ushort eventId,
        byte version,
        byte opcode,
        byte pointerSize,
        byte flags,
        uint processId,
        long timeStamp,
        ulong processStartKey,
        byte* userData,
        ushort userDataLength)
    {
        byte* buffer = _buffer;
        if (buffer is null)
        {
            return false;
        }

        int payloadLen = userData is not null && userDataLength > 0
            ? (userDataLength <= _maxPayloadBytes ? userDataLength : _maxPayloadBytes)
            : 0;
        int alignedPayloadLen = (payloadLen + 7) & ~7;
        int recordSize = EtwRingRecordHeader.ExpectedByteSize + alignedPayloadLen;

        long writePos = _writePos.Value;
        int writeIndex = (int)(writePos & _mask);
        int tailSpace = _capacity - writeIndex;

        int destOffset;
        long totalAdvance;
        bool needsWrap = tailSpace < recordSize;
        if (!needsWrap)
        {
            destOffset = writeIndex;
            totalAdvance = recordSize;
        }
        else
        {
            destOffset = 0;
            totalAdvance = tailSpace + (long)recordSize;
        }

        // Fast-path check against producer-local shadow of _readPos to avoid cross-core cache-line
        // bouncing; refresh authoritative _readPos only when shadow indicates insufficient space.
        long freeBytes = _capacity - (writePos - _cachedReadPos.Value);
        if (freeBytes < totalAdvance)
        {
            long freshReadPos = Volatile.Read(ref _readPos.Value);
            _cachedReadPos.Value = freshReadPos;
            freeBytes = _capacity - (writePos - freshReadPos);
            if (freeBytes < totalAdvance)
            {
                _ = Interlocked.Increment(ref _droppedCount.Value);
                return false;
            }
        }

        if (needsWrap)
        {
            // Write wrap sentinel at the tail slot (guaranteed >= 8 bytes because all records are 8-byte aligned).
            *(uint*)(buffer + writeIndex) = EtwRingRecordHeader.WrapSentinel;
        }

        EtwRingRecordHeader* headerPtr = (EtwRingRecordHeader*)(buffer + destOffset);
        headerPtr->TotalRecordSize = (uint)recordSize;
        headerPtr->ProcessId = processId;
        headerPtr->TimeStamp = timeStamp;
        headerPtr->ProcessStartKey = processStartKey;
        headerPtr->ProviderId = providerId;
        headerPtr->EventId = eventId;
        headerPtr->PayloadLength = (ushort)payloadLen;
        headerPtr->Version = version;
        headerPtr->PointerSize = pointerSize;
        headerPtr->Opcode = opcode;
        headerPtr->Flags = flags;

        if (payloadLen > 0)
        {
            Buffer.MemoryCopy(
                source: userData,
                destination: buffer + destOffset + EtwRingRecordHeader.ExpectedByteSize,
                destinationSizeInBytes: payloadLen,
                sourceBytesToCopy: payloadLen);
        }

        // Release store publishes both any wrap sentinel and the complete record atomically.
        Volatile.Write(ref _writePos.Value, writePos + totalAdvance);
        return true;
    }

    /// <summary>
    /// Peeks the next unread record in zero-copy fashion. Caller MUST invoke
    /// <see cref="Advance"/> with <paramref name="advanceBytes"/> once finished reading
    /// <paramref name="payload"/>. Must be called by at most one consumer thread at a time.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool TryPeek(
        out EtwRingRecordHeader header,
        out ReadOnlySpan<byte> payload,
        out int advanceBytes)
    {
        byte* buffer = _buffer;
        if (buffer is null)
        {
            header = default;
            payload = ReadOnlySpan<byte>.Empty;
            advanceBytes = 0;
            return false;
        }

        long readPos = _readPos.Value;
        long writePos = _cachedWritePos.Value;
        if (readPos == writePos)
        {
            writePos = Volatile.Read(ref _writePos.Value);
            _cachedWritePos.Value = writePos;
            if (readPos == writePos)
            {
                header = default;
                payload = ReadOnlySpan<byte>.Empty;
                advanceBytes = 0;
                return false;
            }
        }

        int readIndex = (int)(readPos & _mask);
        int skippedWrap = 0;
        uint firstWord = *(uint*)(buffer + readIndex);
        if (firstWord == EtwRingRecordHeader.WrapSentinel)
        {
            skippedWrap = _capacity - readIndex;
            readPos += skippedWrap;
            if (readPos >= writePos)
            {
                writePos = Volatile.Read(ref _writePos.Value);
                _cachedWritePos.Value = writePos;
                if (readPos >= writePos)
                {
                    Volatile.Write(ref _readPos.Value, readPos);
                    header = default;
                    payload = ReadOnlySpan<byte>.Empty;
                    advanceBytes = 0;
                    return false;
                }
            }

            readIndex = 0;
        }

        EtwRingRecordHeader* headerPtr = (EtwRingRecordHeader*)(buffer + readIndex);
        header = *headerPtr;

        int payloadLen = header.PayloadLength;
        int recordSize = (int)header.TotalRecordSize;
        if (recordSize < EtwRingRecordHeader.ExpectedByteSize
            || readIndex + recordSize > _capacity
            || EtwRingRecordHeader.ExpectedByteSize + payloadLen > recordSize)
        {
            // Defensive recovery against corrupted length: advance to writer cursor.
            Volatile.Write(ref _readPos.Value, writePos);
            header = default;
            payload = ReadOnlySpan<byte>.Empty;
            advanceBytes = 0;
            return false;
        }

        payload = payloadLen > 0
            ? new ReadOnlySpan<byte>(buffer + readIndex + EtwRingRecordHeader.ExpectedByteSize, payloadLen)
            : ReadOnlySpan<byte>.Empty;
        advanceBytes = skippedWrap + recordSize;
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Advance(int advanceBytes)
    {
        Volatile.Write(ref _readPos.Value, _readPos.Value + advanceBytes);
    }

    /// <summary>
    /// Resets cursors and drop counters. Only safe when both producer and consumer threads are
    /// completely stopped (never call during live watchdog recovery).
    /// </summary>
    public void Reset()
    {
        Volatile.Write(ref _writePos.Value, 0L);
        Volatile.Write(ref _cachedReadPos.Value, 0L);
        Volatile.Write(ref _readPos.Value, 0L);
        Volatile.Write(ref _cachedWritePos.Value, 0L);
        Volatile.Write(ref _droppedCount.Value, 0L);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        byte* ptr = _buffer;
        _buffer = null;
        if (ptr is not null)
        {
            NativeMemory.AlignedFree(ptr);
        }
    }
}
