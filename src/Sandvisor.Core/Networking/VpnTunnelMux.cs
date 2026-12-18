using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Threading.Channels;

namespace Sandvisor.Core.Networking;

public enum VpnMuxFrameType : byte
{
    Open = 1,
    OpenAck = 2,
    Data = 3,
    HalfClose = 4,
    Reset = 5,
    WindowUpdate = 6,
    Ping = 7,
    Pong = 8,
}

/// <summary>
/// Bidirectional credit-based stream multiplexer running over a single ordered byte stream
/// (HvSocket in production or TCP loopback in integration tests).
/// </summary>
public sealed class VpnTunnelMux : IAsyncDisposable
{
    public const int FrameHeaderSize = 9;
    public const int MaxFramePayloadBytes = 65536;
    public const int InitialStreamWindowBytes = 512 * 1024;
    public const int WindowUpdateThresholdBytes = 128 * 1024;
    public const int MaxConcurrentStreams = 512;
    public const long MaxTotalQueuedReceiveBytes = 32L * 1024 * 1024;

    private static readonly TimeSpan s_openAckTimeout = TimeSpan.FromSeconds(15);

    private readonly Stream _transport;
    private readonly bool _ownsTransport;
    private readonly Func<VpnMuxStream, CancellationToken, Task>? _incomingStreamHandler;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<uint, VpnMuxStream> _streams = new();
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly Task _readLoopTask;

    private uint _nextStreamId;
    private long _totalQueuedReceiveBytes;
    private int _disposed;
    private Exception? _fatalFault;

    public VpnTunnelMux(
        Stream transport,
        Func<VpnMuxStream, CancellationToken, Task>? incomingStreamHandler = null,
        bool ownsTransport = true)
    {
        ArgumentNullException.ThrowIfNull(transport);

        _transport = transport;
        _ownsTransport = ownsTransport;
        _incomingStreamHandler = incomingStreamHandler;
        _readLoopTask = Task.Run(ReadLoopAsync);
    }

    public bool IsConnected => Volatile.Read(ref _disposed) == 0 && !_readLoopTask.IsCompleted;

    public int ActiveStreamCount => _streams.Count;

    public long TotalQueuedReceiveBytes => Volatile.Read(ref _totalQueuedReceiveBytes);

    public Task Completion => _readLoopTask;

    internal bool TryReserveReceiveBytes(int length)
    {
        if (length <= 0)
        {
            return true;
        }

        long updated = Interlocked.Add(ref _totalQueuedReceiveBytes, length);
        if (updated > MaxTotalQueuedReceiveBytes)
        {
            Interlocked.Add(ref _totalQueuedReceiveBytes, -length);
            return false;
        }

        return true;
    }

    internal void ReleaseReceiveBytes(int length)
    {
        if (length <= 0)
        {
            return;
        }

        while (true)
        {
            long current = Volatile.Read(ref _totalQueuedReceiveBytes);
            long next = Math.Max(0L, current - length);
            if (Interlocked.CompareExchange(ref _totalQueuedReceiveBytes, next, current) == current)
            {
                return;
            }
        }
    }

    public async Task<VpnMuxStream> OpenStreamAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfUnavailable();

        if (_streams.Count >= MaxConcurrentStreams)
        {
            throw new IOException($"VPN tunnel multiplexer reached the maximum concurrent stream limit ({MaxConcurrentStreams}).");
        }

        uint streamId = Interlocked.Increment(ref _nextStreamId);
        if (streamId == 0)
        {
            streamId = Interlocked.Increment(ref _nextStreamId);
        }

        var stream = new VpnMuxStream(this, streamId, isLocallyOpened: true);
        if (!_streams.TryAdd(streamId, stream))
        {
            stream.Dispose();
            throw new IOException($"Duplicate VPN mux stream ID {streamId}.");
        }

        try
        {
            await SendFrameAsync(VpnMuxFrameType.Open, streamId, ReadOnlyMemory<byte>.Empty, cancellationToken)
                .ConfigureAwait(false);

            using var ackCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
            ackCts.CancelAfter(s_openAckTimeout);
            await stream.WaitForOpenAckAsync(ackCts.Token).ConfigureAwait(false);
            return stream;
        }
        catch
        {
            RemoveStream(streamId);
            stream.FailFromMux(new IOException("VPN mux stream open failed."));
            stream.Dispose();
            throw;
        }
    }

    public Task SendPingAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfUnavailable();
        return SendFrameAsync(VpnMuxFrameType.Ping, 0u, ReadOnlyMemory<byte>.Empty, cancellationToken);
    }

    public void ResetAllActiveStreams()
    {
        foreach (KeyValuePair<uint, VpnMuxStream> entry in _streams)
        {
            if (_streams.TryRemove(entry.Key, out VpnMuxStream? stream))
            {
                stream.FailFromMux(new IOException("VPN tunnel stream reset."));
                _ = SendFrameBestEffortAsync(VpnMuxFrameType.Reset, entry.Key, ReadOnlyMemory<byte>.Empty);
            }
        }
    }

    internal async Task SendFrameAsync(
        VpnMuxFrameType type,
        uint streamId,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken)
    {
        if (payload.Length > MaxFramePayloadBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(payload),
                $"Frame payload length {payload.Length} exceeds limit {MaxFramePayloadBytes}.");
        }

        ThrowIfUnavailable();

        byte[] header = ArrayPool<byte>.Shared.Rent(FrameHeaderSize);
        bool lockTaken = false;
        try
        {
            header[0] = (byte)type;
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(1, 4), streamId);
            BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(5, 4), payload.Length);

            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
            await _writeLock.WaitAsync(linkedCts.Token).ConfigureAwait(false);
            lockTaken = true;

            await _transport.WriteAsync(header.AsMemory(0, FrameHeaderSize), linkedCts.Token).ConfigureAwait(false);
            if (!payload.IsEmpty)
            {
                await _transport.WriteAsync(payload, linkedCts.Token).ConfigureAwait(false);
            }
        }
        finally
        {
            if (lockTaken)
            {
                _writeLock.Release();
            }

            ArrayPool<byte>.Shared.Return(header);
        }
    }

    internal Task SendWindowUpdateBestEffortAsync(uint streamId, int incrementBytes)
    {
        if (incrementBytes <= 0 || Volatile.Read(ref _disposed) != 0)
        {
            return Task.CompletedTask;
        }

        byte[] payload = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(payload, incrementBytes);
        return SendFrameBestEffortAsync(VpnMuxFrameType.WindowUpdate, streamId, payload);
    }

    internal async Task SendFrameBestEffortAsync(
        VpnMuxFrameType type,
        uint streamId,
        ReadOnlyMemory<byte> payload)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            await SendFrameAsync(type, streamId, payload, _disposeCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // Transport already closing or closed.
        }
    }

    internal void RemoveStream(uint streamId)
    {
        _streams.TryRemove(streamId, out _);
    }

    private void ThrowIfUnavailable()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        Exception? fault = Volatile.Read(ref _fatalFault);
        if (fault is not null)
        {
            throw new IOException("VPN tunnel multiplexer transport closed.", fault);
        }
    }

    private async Task ReadLoopAsync()
    {
        byte[] header = new byte[FrameHeaderSize];
        CancellationToken token = _disposeCts.Token;

        try
        {
            while (!token.IsCancellationRequested)
            {
                bool headerRead = await TryReadExactAsync(_transport, header, FrameHeaderSize, token)
                    .ConfigureAwait(false);
                if (!headerRead)
                {
                    break;
                }

                var frameType = (VpnMuxFrameType)header[0];
                uint streamId = BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(1, 4));
                int payloadLength = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(5, 4));

                if (payloadLength < 0 || payloadLength > MaxFramePayloadBytes)
                {
                    throw new InvalidDataException($"Invalid VPN mux frame payload length {payloadLength}.");
                }

                byte[]? rentedPayload = null;
                if (payloadLength > 0)
                {
                    rentedPayload = ArrayPool<byte>.Shared.Rent(payloadLength);
                    bool payloadRead = await TryReadExactAsync(_transport, rentedPayload, payloadLength, token)
                        .ConfigureAwait(false);
                    if (!payloadRead)
                    {
                        ArrayPool<byte>.Shared.Return(rentedPayload);
                        break;
                    }
                }

                try
                {
                    HandleFrame(frameType, streamId, rentedPayload, payloadLength);
                    rentedPayload = null; // Ownership transferred to HandleFrame / stream queue when Data.
                }
                finally
                {
                    if (rentedPayload is not null)
                    {
                        ArrayPool<byte>.Shared.Return(rentedPayload);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            // Graceful disposal.
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Interlocked.CompareExchange(ref _fatalFault, ex, null);
        }
        finally
        {
            var closeEx = Volatile.Read(ref _fatalFault)
                ?? new IOException("VPN tunnel multiplexer transport disconnected.");
            foreach (KeyValuePair<uint, VpnMuxStream> entry in _streams)
            {
                if (_streams.TryRemove(entry.Key, out VpnMuxStream? stream))
                {
                    stream.FailFromMux(closeEx);
                }
            }
        }
    }

    private void HandleFrame(VpnMuxFrameType type, uint streamId, byte[]? rentedPayload, int payloadLength)
    {
        bool returnPayload = true;
        try
        {
            switch (type)
            {
                case VpnMuxFrameType.Open:
                    HandleIncomingOpen(streamId);
                    break;

                case VpnMuxFrameType.OpenAck:
                    if (_streams.TryGetValue(streamId, out VpnMuxStream? pending))
                    {
                        pending.CompleteOpenAck();
                    }

                    break;

                case VpnMuxFrameType.Data:
                    if (payloadLength > 0 && rentedPayload is not null)
                    {
                        if (_streams.TryGetValue(streamId, out VpnMuxStream? target))
                        {
                            if (target.TryEnqueueIncomingData(rentedPayload, payloadLength))
                            {
                                returnPayload = false;
                            }
                            else
                            {
                                // Peer violated flow-control window or stream already closed; reset stream.
                                RemoveStream(streamId);
                                target.FailFromMux(new IOException("VPN mux stream receive buffer exceeded."));
                                _ = SendFrameBestEffortAsync(VpnMuxFrameType.Reset, streamId, ReadOnlyMemory<byte>.Empty);
                            }
                        }
                    }

                    break;

                case VpnMuxFrameType.HalfClose:
                    if (_streams.TryGetValue(streamId, out VpnMuxStream? halfClosed))
                    {
                        halfClosed.CompleteRemoteWrite();
                    }

                    break;

                case VpnMuxFrameType.Reset:
                    if (_streams.TryRemove(streamId, out VpnMuxStream? resetTarget))
                    {
                        resetTarget.FailFromMux(new IOException("VPN mux stream reset by peer."));
                    }

                    break;

                case VpnMuxFrameType.WindowUpdate:
                    if (payloadLength >= 4 && rentedPayload is not null
                        && _streams.TryGetValue(streamId, out VpnMuxStream? windowTarget))
                    {
                        int delta = BinaryPrimitives.ReadInt32BigEndian(rentedPayload.AsSpan(0, 4));
                        if (delta > 0)
                        {
                            windowTarget.AddSendWindow(delta);
                        }
                    }

                    break;

                case VpnMuxFrameType.Ping:
                    _ = SendFrameBestEffortAsync(VpnMuxFrameType.Pong, 0u, ReadOnlyMemory<byte>.Empty);
                    break;

                case VpnMuxFrameType.Pong:
                    break;

                default:
                    throw new InvalidDataException($"Unknown VPN mux frame type {(byte)type}.");
            }
        }
        finally
        {
            if (returnPayload && rentedPayload is not null)
            {
                ArrayPool<byte>.Shared.Return(rentedPayload);
            }
        }
    }

    private void HandleIncomingOpen(uint streamId)
    {
        if (streamId == 0 || _incomingStreamHandler is null || _streams.Count >= MaxConcurrentStreams)
        {
            _ = SendFrameBestEffortAsync(VpnMuxFrameType.Reset, streamId, ReadOnlyMemory<byte>.Empty);
            return;
        }

        var stream = new VpnMuxStream(this, streamId, isLocallyOpened: false);
        if (!_streams.TryAdd(streamId, stream))
        {
            stream.Dispose();
            _ = SendFrameBestEffortAsync(VpnMuxFrameType.Reset, streamId, ReadOnlyMemory<byte>.Empty);
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await SendFrameAsync(VpnMuxFrameType.OpenAck, streamId, ReadOnlyMemory<byte>.Empty, _disposeCts.Token)
                    .ConfigureAwait(false);
                await _incomingStreamHandler(stream, _disposeCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
            {
                // Normal stream teardown.
            }
            catch (Exception)
            {
                // Keep mux alive on individual stream handler failure.
            }
            finally
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }
        });
    }

    internal static async Task<bool> TryReadExactAsync(
        Stream stream,
        byte[] buffer,
        int count,
        CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset), cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
            {
                return false;
            }

            offset += read;
        }

        return true;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            await _disposeCts.CancelAsync().ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }

        if (_ownsTransport)
        {
            try
            {
                await _transport.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                // Best-effort transport teardown.
            }
        }

        try
        {
            await _readLoopTask.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
        {
            // Expected on shutdown.
        }

        foreach (KeyValuePair<uint, VpnMuxStream> entry in _streams)
        {
            if (_streams.TryRemove(entry.Key, out VpnMuxStream? stream))
            {
                stream.FailFromMux(new ObjectDisposedException(nameof(VpnTunnelMux)));
            }
        }

        _writeLock.Dispose();
        _disposeCts.Dispose();
    }
}

public sealed class VpnMuxStream : Stream
{
    private readonly record struct IncomingChunk(byte[] Buffer, int Length);

    private readonly VpnTunnelMux _mux;
    private readonly uint _streamId;
    private readonly Channel<IncomingChunk> _receiveQueue;
    private readonly TaskCompletionSource _openAckTcs;
    private readonly Lock _receiveQueueLock = new();
    private readonly Lock _sendWindowLock = new();
    private readonly CancellationTokenSource _abortCts = new();

    private TaskCompletionSource _sendWindowAvailable = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _sendWindowBytes = VpnTunnelMux.InitialStreamWindowBytes;
    private int _queuedReceiveBytes;
    private int _unreportedConsumedBytes;
    private IncomingChunk? _currentChunk;
    private int _currentChunkOffset;
    private int _writeClosed;
    private int _remoteClosed;
    private int _disposed;
    private Exception? _fault;

    internal VpnMuxStream(VpnTunnelMux mux, uint streamId, bool isLocallyOpened)
    {
        _mux = mux;
        _streamId = streamId;
        _receiveQueue = Channel.CreateUnbounded<IncomingChunk>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = true,
        });
        _openAckTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!isLocallyOpened)
        {
            _openAckTcs.TrySetResult();
        }
    }

    public uint StreamId => _streamId;

    public override bool CanRead => Volatile.Read(ref _disposed) == 0;

    public override bool CanSeek => false;

    public override bool CanWrite => Volatile.Read(ref _disposed) == 0 && Volatile.Read(ref _writeClosed) == 0;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    internal Task WaitForOpenAckAsync(CancellationToken cancellationToken) =>
        _openAckTcs.Task.WaitAsync(cancellationToken);

    internal void CompleteOpenAck() => _openAckTcs.TrySetResult();

    internal bool TryEnqueueIncomingData(byte[] rentedBuffer, int length)
    {
        lock (_receiveQueueLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _remoteClosed) != 0)
            {
                return false;
            }

            // Enforce both per-stream and global per-VM memory budgets to prevent multi-stream amplification.
            if (!_mux.TryReserveReceiveBytes(length))
            {
                return false;
            }

            int newQueued = Interlocked.Add(ref _queuedReceiveBytes, length);
            if (newQueued > VpnTunnelMux.InitialStreamWindowBytes + VpnTunnelMux.MaxFramePayloadBytes * 2)
            {
                Interlocked.Add(ref _queuedReceiveBytes, -length);
                _mux.ReleaseReceiveBytes(length);
                return false;
            }

            if (!_receiveQueue.Writer.TryWrite(new IncomingChunk(rentedBuffer, length)))
            {
                Interlocked.Add(ref _queuedReceiveBytes, -length);
                _mux.ReleaseReceiveBytes(length);
                return false;
            }

            return true;
        }
    }

    internal void CompleteRemoteWrite()
    {
        if (Interlocked.Exchange(ref _remoteClosed, 1) == 0)
        {
            lock (_receiveQueueLock)
            {
                _receiveQueue.Writer.TryComplete();
            }
        }
    }

    internal void FailFromMux(Exception error)
    {
        Interlocked.CompareExchange(ref _fault, error, null);
        _openAckTcs.TrySetException(error);
        Interlocked.Exchange(ref _remoteClosed, 1);
        lock (_receiveQueueLock)
        {
            _receiveQueue.Writer.TryComplete(error);
        }

        lock (_sendWindowLock)
        {
            _sendWindowAvailable.TrySetException(error);
        }

        try
        {
            _abortCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }
    }

    internal void AddSendWindow(int delta)
    {
        lock (_sendWindowLock)
        {
            _sendWindowBytes = Math.Min(int.MaxValue / 2, _sendWindowBytes + delta);
            if (_sendWindowBytes > 0)
            {
                _sendWindowAvailable.TrySetResult();
            }
        }
    }

    public async Task ShutdownWriteAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _writeClosed, 1) != 0 || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            await _mux.SendFrameAsync(VpnMuxFrameType.HalfClose, _streamId, ReadOnlyMemory<byte>.Empty, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // Stream or mux already tearing down.
        }
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (buffer.IsEmpty)
        {
            return 0;
        }

        while (true)
        {
            int copied = 0;
            lock (_receiveQueueLock)
            {
                if (_currentChunk is null && _receiveQueue.Reader.TryRead(out IncomingChunk next))
                {
                    _currentChunk = next;
                    _currentChunkOffset = 0;
                }

                if (_currentChunk is IncomingChunk active)
                {
                    int remaining = active.Length - _currentChunkOffset;
                    int toCopy = Math.Min(remaining, buffer.Length);
                    active.Buffer.AsSpan(_currentChunkOffset, toCopy).CopyTo(buffer.Span);
                    _currentChunkOffset += toCopy;

                    if (_currentChunkOffset >= active.Length)
                    {
                        ArrayPool<byte>.Shared.Return(active.Buffer);
                        _currentChunk = null;
                        _currentChunkOffset = 0;
                    }

                    int released = ConsumeQueuedReceiveBytes(toCopy);
                    if (released > 0)
                    {
                        _mux.ReleaseReceiveBytes(released);
                    }

                    copied = toCopy;
                }
            }

            if (copied > 0)
            {
                ReportConsumedWindow(copied);
                return copied;
            }

            bool hasNext;
            try
            {
                hasNext = await _receiveQueue.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
                Exception? fault = Volatile.Read(ref _fault);
                if (fault is not null)
                {
                    throw new IOException("VPN mux stream failed.", fault);
                }

                return 0;
            }

            if (!hasNext)
            {
                Exception? fault = Volatile.Read(ref _fault);
                if (fault is not null)
                {
                    throw new IOException("VPN mux stream failed.", fault);
                }

                return 0;
            }
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Volatile.Read(ref _writeClosed) != 0)
        {
            throw new IOException("VPN mux stream write half is closed.");
        }

        int offset = 0;
        while (offset < buffer.Length)
        {
            int maxChunk = Math.Min(VpnTunnelMux.MaxFramePayloadBytes, buffer.Length - offset);
            int allowed = await ReserveSendWindowAsync(maxChunk, cancellationToken).ConfigureAwait(false);
            await _mux.SendFrameAsync(
                VpnMuxFrameType.Data,
                _streamId,
                buffer.Slice(offset, allowed),
                cancellationToken).ConfigureAwait(false);
            offset += allowed;
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    private async ValueTask<int> ReserveSendWindowAsync(int requested, CancellationToken cancellationToken)
    {
        while (true)
        {
            Task waitTask;
            lock (_sendWindowLock)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

                Exception? fault = Volatile.Read(ref _fault);
                if (fault is not null)
                {
                    throw new IOException("VPN mux stream reset.", fault);
                }

                if (_sendWindowBytes > 0)
                {
                    int granted = Math.Min(requested, _sendWindowBytes);
                    _sendWindowBytes -= granted;
                    if (_sendWindowBytes == 0 && _sendWindowAvailable.Task.IsCompleted)
                    {
                        _sendWindowAvailable = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    }

                    return granted;
                }

                waitTask = _sendWindowAvailable.Task;
            }

            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _abortCts.Token);
            await waitTask.WaitAsync(linkedCts.Token).ConfigureAwait(false);
        }
    }

    private void ReportConsumedWindow(int bytes)
    {
        int total = Interlocked.Add(ref _unreportedConsumedBytes, bytes);
        if (total >= VpnTunnelMux.WindowUpdateThresholdBytes)
        {
            int toSend = Interlocked.Exchange(ref _unreportedConsumedBytes, 0);
            if (toSend > 0)
            {
                _ = _mux.SendWindowUpdateBestEffortAsync(_streamId, toSend);
            }
        }
    }

    private int ConsumeQueuedReceiveBytes(int requested)
    {
        if (requested <= 0)
        {
            return 0;
        }

        while (true)
        {
            int current = Volatile.Read(ref _queuedReceiveBytes);
            if (current <= 0)
            {
                return 0;
            }

            int actual = Math.Min(current, requested);
            if (Interlocked.CompareExchange(ref _queuedReceiveBytes, current - actual, current) == current)
            {
                return actual;
            }
        }
    }

    private void DrainPendingReceiveChunks()
    {
        if (_currentChunk is IncomingChunk active)
        {
            ArrayPool<byte>.Shared.Return(active.Buffer);
            _currentChunk = null;
            _currentChunkOffset = 0;
        }

        while (_receiveQueue.Reader.TryRead(out IncomingChunk queued))
        {
            ArrayPool<byte>.Shared.Return(queued.Buffer);
        }

        int remaining = ConsumeQueuedReceiveBytes(int.MaxValue);
        if (remaining > 0)
        {
            _mux.ReleaseReceiveBytes(remaining);
        }
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _mux.RemoveStream(_streamId);
        bool cleanHalfClose = Volatile.Read(ref _remoteClosed) != 0 && Volatile.Read(ref _writeClosed) != 0;
        if (!cleanHalfClose && Volatile.Read(ref _fault) is null)
        {
            await _mux.SendFrameBestEffortAsync(VpnMuxFrameType.Reset, _streamId, ReadOnlyMemory<byte>.Empty)
                .ConfigureAwait(false);
        }

        lock (_receiveQueueLock)
        {
            _receiveQueue.Writer.TryComplete();
            DrainPendingReceiveChunks();
        }
        _openAckTcs.TrySetCanceled();
        lock (_sendWindowLock)
        {
            _sendWindowAvailable.TrySetCanceled();
        }

        try
        {
            await _abortCts.CancelAsync().ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }

        _abortCts.Dispose();
        await base.DisposeAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _mux.RemoveStream(_streamId);
            bool cleanHalfClose = Volatile.Read(ref _remoteClosed) != 0 && Volatile.Read(ref _writeClosed) != 0;
            if (!cleanHalfClose && Volatile.Read(ref _fault) is null)
            {
                _ = _mux.SendFrameBestEffortAsync(VpnMuxFrameType.Reset, _streamId, ReadOnlyMemory<byte>.Empty);
            }

            lock (_receiveQueueLock)
            {
                _receiveQueue.Writer.TryComplete();
                DrainPendingReceiveChunks();
            }

            _openAckTcs.TrySetCanceled();
            lock (_sendWindowLock)
            {
                _sendWindowAvailable.TrySetCanceled();
            }

            try
            {
                _abortCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Already disposed.
            }

            _abortCts.Dispose();
        }

        base.Dispose(disposing);
    }
}
