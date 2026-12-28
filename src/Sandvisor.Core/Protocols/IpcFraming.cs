using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace Sandvisor.Core.Protocols;

public static class IpcFraming
{
    public const int MaxFrameSizeBytes = 16 * 1024 * 1024;
    public const int LengthPrefixSizeBytes = sizeof(int);

    public static async ValueTask SendAsync<T>(
        Stream stream,
        T message,
        JsonTypeInfo<T> jsonTypeInfo,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(jsonTypeInfo);

        using var frameStream = new PooledFrameStream(LengthPrefixSizeBytes);
        using (var writer = new Utf8JsonWriter((IBufferWriter<byte>)frameStream))
        {
            JsonSerializer.Serialize(writer, message, jsonTypeInfo);
            writer.Flush();
        }

        int payloadLength = frameStream.WrittenCount - LengthPrefixSizeBytes;
        if (payloadLength <= 0 || payloadLength > MaxFrameSizeBytes)
        {
            throw new InvalidDataException(
                $"IPC frame payload length {payloadLength} is outside valid range 1..{MaxFrameSizeBytes}.");
        }

        BinaryPrimitives.WriteInt32LittleEndian(frameStream.RawBuffer.AsSpan(0, LengthPrefixSizeBytes), payloadLength);
        await stream.WriteAsync(frameStream.WrittenMemory, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private sealed class PooledFrameStream : IBufferWriter<byte>, IDisposable
    {
        private const int MaxTotalBytes = LengthPrefixSizeBytes + MaxFrameSizeBytes;

        private readonly int _reservedPrefixBytes;
        private byte[] _buffer;
        private int _index;

        public PooledFrameStream(int reservedPrefixBytes, int initialCapacity = 4096)
        {
            _reservedPrefixBytes = reservedPrefixBytes;
            _buffer = ArrayPool<byte>.Shared.Rent(Math.Max(initialCapacity, reservedPrefixBytes + 256));
            _index = reservedPrefixBytes;
        }

        public byte[] RawBuffer => _buffer;

        public int WrittenCount => _index;

        public ReadOnlyMemory<byte> WrittenMemory => _buffer.AsMemory(0, _index);

        public void Advance(int count)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(count);

            long nextIndex = (long)_index + count;
            if (nextIndex > _buffer.Length)
            {
                throw new InvalidOperationException("Cannot advance past the end of the pooled frame buffer.");
            }

            if (nextIndex - _reservedPrefixBytes > MaxFrameSizeBytes)
            {
                throw new InvalidDataException(
                    $"IPC frame payload length exceeds maximum allowed size of {MaxFrameSizeBytes} bytes.");
            }

            _index = (int)nextIndex;
        }

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            EnsureCapacity(sizeHint);
            int available = Math.Min(_buffer.Length, MaxTotalBytes) - _index;
            return _buffer.AsMemory(_index, available);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            EnsureCapacity(sizeHint);
            int available = Math.Min(_buffer.Length, MaxTotalBytes) - _index;
            return _buffer.AsSpan(_index, available);
        }

        private void EnsureCapacity(int sizeHint)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(sizeHint);

            int required = sizeHint == 0 ? 1 : sizeHint;
            int maxRemaining = MaxTotalBytes - _index;
            if (required > maxRemaining)
            {
                throw new InvalidDataException(
                    $"IPC frame payload length exceeds maximum allowed size of {MaxFrameSizeBytes} bytes.");
            }

            int available = Math.Min(_buffer.Length, MaxTotalBytes) - _index;
            if (available >= required)
            {
                return;
            }

            long doubled = (long)_buffer.Length * 2L;
            long neededTotal = (long)_index + required;
            int nextSize = (int)Math.Min(Math.Max(doubled, neededTotal), MaxTotalBytes);
            byte[] next = ArrayPool<byte>.Shared.Rent(nextSize);
            _buffer.AsSpan(0, _index).CopyTo(next);
            CryptographicOperations.ZeroMemory(_buffer);
            ArrayPool<byte>.Shared.Return(_buffer);
            _buffer = next;
        }

        public void Dispose()
        {
            byte[] toReturn = _buffer;
            _buffer = [];
            _index = 0;
            if (toReturn.Length > 0)
            {
                CryptographicOperations.ZeroMemory(toReturn);
                ArrayPool<byte>.Shared.Return(toReturn);
            }
        }
    }

    public static async ValueTask<T?> ReceiveAsync<T>(
        Stream stream,
        JsonTypeInfo<T> jsonTypeInfo,
        CancellationToken cancellationToken = default)
    {
        return await ReceiveAsync(stream, jsonTypeInfo, MaxFrameSizeBytes, cancellationToken).ConfigureAwait(false);
    }

    public static async ValueTask<T?> ReceiveAsync<T>(
        Stream stream,
        JsonTypeInfo<T> jsonTypeInfo,
        int maxFrameSizeBytes,
        CancellationToken cancellationToken = default)
    {
        return await ReceiveValidatedAsync(
            stream,
            jsonTypeInfo,
            maxFrameSizeBytes,
            payloadValidator: null,
            cancellationToken).ConfigureAwait(false);
    }

    public static async ValueTask<T?> ReceiveValidatedAsync<T>(
        Stream stream,
        JsonTypeInfo<T> jsonTypeInfo,
        int maxFrameSizeBytes,
        Action<ReadOnlySpan<byte>>? payloadValidator,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(jsonTypeInfo);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxFrameSizeBytes);
        int effectiveMaxFrameSize = Math.Min(maxFrameSizeBytes, MaxFrameSizeBytes);

        int frameLength = await ReadValidatedFrameLengthAsync(
            stream,
            effectiveMaxFrameSize,
            firstByteTimeout: null,
            frameBodyTimeout: null,
            cancellationToken).ConfigureAwait(false);
        if (frameLength == 0)
        {
            return default;
        }

        byte[] buffer = ArrayPool<byte>.Shared.Rent(frameLength);
        try
        {
            await stream.ReadExactlyAsync(buffer.AsMemory(0, frameLength), cancellationToken).ConfigureAwait(false);
            ReadOnlySpan<byte> payload = buffer.AsSpan(0, frameLength);
            payloadValidator?.Invoke(payload);
            return JsonSerializer.Deserialize(payload, jsonTypeInfo);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, frameLength));
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public static async ValueTask<T?> ReceiveWithSplitTimeoutsAsync<T>(
        Stream stream,
        JsonTypeInfo<T> jsonTypeInfo,
        TimeSpan firstByteTimeout,
        TimeSpan frameBodyTimeout,
        int maxFrameSizeBytes = MaxFrameSizeBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(jsonTypeInfo);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxFrameSizeBytes);
        int effectiveMaxFrameSize = Math.Min(maxFrameSizeBytes, MaxFrameSizeBytes);

        int frameLength = await ReadValidatedFrameLengthAsync(
            stream,
            effectiveMaxFrameSize,
            firstByteTimeout,
            frameBodyTimeout,
            cancellationToken).ConfigureAwait(false);
        if (frameLength == 0)
        {
            return default;
        }

        using var bodyCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        bodyCts.CancelAfter(frameBodyTimeout);

        byte[] buffer = ArrayPool<byte>.Shared.Rent(frameLength);
        try
        {
            await stream.ReadExactlyAsync(buffer.AsMemory(0, frameLength), bodyCts.Token).ConfigureAwait(false);
            return JsonSerializer.Deserialize(buffer.AsSpan(0, frameLength), jsonTypeInfo);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, frameLength));
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public static async ValueTask WriteFrameAsync(
        Stream stream,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        if (payload.IsEmpty || payload.Length > MaxFrameSizeBytes)
        {
            throw new InvalidDataException(
                $"IPC frame payload length {payload.Length} is outside valid range 1..{MaxFrameSizeBytes}.");
        }

        int totalLength = LengthPrefixSizeBytes + payload.Length;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(totalLength);
        try
        {
            BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(0, LengthPrefixSizeBytes), payload.Length);
            payload.Span.CopyTo(buffer.AsSpan(LengthPrefixSizeBytes, payload.Length));

            await stream.WriteAsync(buffer.AsMemory(0, totalLength), cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, totalLength));
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public static async ValueTask<byte[]?> ReadFrameAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        int frameLength = await ReadValidatedFrameLengthAsync(
            stream,
            MaxFrameSizeBytes,
            firstByteTimeout: null,
            frameBodyTimeout: null,
            cancellationToken).ConfigureAwait(false);
        if (frameLength == 0)
        {
            return null;
        }

        byte[] payload = new byte[frameLength];
        await stream.ReadExactlyAsync(payload.AsMemory(0, frameLength), cancellationToken).ConfigureAwait(false);
        return payload;
    }

    private static async ValueTask<int> ReadValidatedFrameLengthAsync(
        Stream stream,
        int maxFrameSizeBytes,
        TimeSpan? firstByteTimeout,
        TimeSpan? frameBodyTimeout,
        CancellationToken cancellationToken)
    {
        byte[] lengthBuffer = ArrayPool<byte>.Shared.Rent(LengthPrefixSizeBytes);
        try
        {
            int firstRead;
            if (firstByteTimeout.HasValue)
            {
                using var firstCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                firstCts.CancelAfter(firstByteTimeout.Value);
                firstRead = await stream.ReadAsync(
                    lengthBuffer.AsMemory(0, LengthPrefixSizeBytes),
                    firstCts.Token).ConfigureAwait(false);
            }
            else
            {
                firstRead = await stream.ReadAsync(
                    lengthBuffer.AsMemory(0, LengthPrefixSizeBytes),
                    cancellationToken).ConfigureAwait(false);
            }

            if (firstRead == 0)
            {
                return 0;
            }

            if (firstRead < LengthPrefixSizeBytes)
            {
                if (frameBodyTimeout.HasValue)
                {
                    using var headerRestCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    headerRestCts.CancelAfter(frameBodyTimeout.Value);
                    await stream.ReadExactlyAsync(
                        lengthBuffer.AsMemory(firstRead, LengthPrefixSizeBytes - firstRead),
                        headerRestCts.Token).ConfigureAwait(false);
                }
                else
                {
                    await stream.ReadExactlyAsync(
                        lengthBuffer.AsMemory(firstRead, LengthPrefixSizeBytes - firstRead),
                        cancellationToken).ConfigureAwait(false);
                }
            }

            int frameLength = BinaryPrimitives.ReadInt32LittleEndian(lengthBuffer.AsSpan(0, LengthPrefixSizeBytes));
            if (frameLength <= 0 || frameLength > maxFrameSizeBytes)
            {
                throw new InvalidDataException(
                    $"IPC frame length {frameLength} is outside valid range 1..{maxFrameSizeBytes}.");
            }

            return frameLength;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(lengthBuffer);
        }
    }
}
