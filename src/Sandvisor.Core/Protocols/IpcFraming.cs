using System.Buffers;
using System.Buffers.Binary;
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

        using var frameBuffer = new PooledFrameBufferWriter(LengthPrefixSizeBytes);
        using (var writer = new Utf8JsonWriter(frameBuffer))
        {
            JsonSerializer.Serialize(writer, message, jsonTypeInfo);
            writer.Flush();
        }

        int payloadLength = frameBuffer.WrittenCount - LengthPrefixSizeBytes;
        if (payloadLength <= 0 || payloadLength > MaxFrameSizeBytes)
        {
            throw new InvalidDataException(
                $"IPC frame payload length {payloadLength} is outside valid range 1..{MaxFrameSizeBytes}.");
        }

        BinaryPrimitives.WriteInt32LittleEndian(frameBuffer.RawBuffer.AsSpan(0, LengthPrefixSizeBytes), payloadLength);
        await stream.WriteAsync(frameBuffer.WrittenMemory, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private sealed class PooledFrameBufferWriter : IBufferWriter<byte>, IDisposable
    {
        private byte[] _buffer;
        private int _index;

        public PooledFrameBufferWriter(int reservedPrefixBytes, int initialCapacity = 4096)
        {
            _buffer = ArrayPool<byte>.Shared.Rent(Math.Max(initialCapacity, reservedPrefixBytes + 256));
            _index = reservedPrefixBytes;
        }

        public byte[] RawBuffer => _buffer;

        public int WrittenCount => _index;

        public ReadOnlyMemory<byte> WrittenMemory => _buffer.AsMemory(0, _index);

        public void Advance(int count)
        {
            if (count < 0 || _index + count > _buffer.Length)
            {
                throw new ArgumentOutOfRangeException(nameof(count));
            }

            _index += count;
        }

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            EnsureCapacity(sizeHint);
            return _buffer.AsMemory(_index);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            EnsureCapacity(sizeHint);
            return _buffer.AsSpan(_index);
        }

        public void Dispose()
        {
            byte[] toReturn = _buffer;
            _buffer = [];
            if (toReturn.Length > 0)
            {
                ArrayPool<byte>.Shared.Return(toReturn);
            }
        }

        private void EnsureCapacity(int sizeHint)
        {
            int required = Math.Max(sizeHint, 256);
            if (_buffer.Length - _index >= required)
            {
                return;
            }

            int nextSize = Math.Max(_buffer.Length * 2, _index + required);
            byte[] next = ArrayPool<byte>.Shared.Rent(nextSize);
            _buffer.AsSpan(0, _index).CopyTo(next);
            ArrayPool<byte>.Shared.Return(_buffer);
            _buffer = next;
        }
    }

    public static async ValueTask<T?> ReceiveAsync<T>(
        Stream stream,
        JsonTypeInfo<T> jsonTypeInfo,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(jsonTypeInfo);

        int frameLength = await ReadValidatedFrameLengthAsync(stream, cancellationToken).ConfigureAwait(false);
        if (frameLength == 0)
        {
            return default;
        }

        byte[] buffer = ArrayPool<byte>.Shared.Rent(frameLength);
        try
        {
            await stream.ReadExactlyAsync(buffer.AsMemory(0, frameLength), cancellationToken).ConfigureAwait(false);
            return JsonSerializer.Deserialize(buffer.AsSpan(0, frameLength), jsonTypeInfo);
        }
        finally
        {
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
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public static async ValueTask<byte[]?> ReadFrameAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        int frameLength = await ReadValidatedFrameLengthAsync(stream, cancellationToken).ConfigureAwait(false);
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
        CancellationToken cancellationToken)
    {
        byte[] lengthBuffer = ArrayPool<byte>.Shared.Rent(LengthPrefixSizeBytes);
        try
        {
            int firstRead = await stream.ReadAsync(
                lengthBuffer.AsMemory(0, LengthPrefixSizeBytes),
                cancellationToken).ConfigureAwait(false);

            if (firstRead == 0)
            {
                return 0;
            }

            if (firstRead < LengthPrefixSizeBytes)
            {
                await stream.ReadExactlyAsync(
                    lengthBuffer.AsMemory(firstRead, LengthPrefixSizeBytes - firstRead),
                    cancellationToken).ConfigureAwait(false);
            }

            int frameLength = BinaryPrimitives.ReadInt32LittleEndian(lengthBuffer.AsSpan(0, LengthPrefixSizeBytes));
            if (frameLength <= 0 || frameLength > MaxFrameSizeBytes)
            {
                throw new InvalidDataException(
                    $"IPC frame length {frameLength} is outside valid range 1..{MaxFrameSizeBytes}.");
            }

            return frameLength;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(lengthBuffer);
        }
    }
}
