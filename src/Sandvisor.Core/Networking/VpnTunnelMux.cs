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
    internal const int PerChunkOverheadBytes = 64;
    internal const int MaxQueuedChunksPerStream = 2048;
    internal const int MaxStreamQueuedPayloadBytes = InitialStreamWindowBytes + MaxFramePayloadBytes * 2;
    internal const int MaxStreamQueuedChargedBytes = (InitialStreamWindowBytes * 2) + (MaxFramePayloadBytes * 4);
    private const int MaxPendingResetFrames = MaxConcurrentStreams * 2;

    private static readonly TimeSpan s_openAckTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan s_defaultTransportWriteTimeout = TimeSpan.FromSeconds(30);

    private readonly Stream _transport;
    private readonly bool _ownsTransport;
    private readonly Func<VpnMuxStream, CancellationToken, Task>? _incomingStreamHandler;
    private readonly TimeSpan _transportWriteTimeout;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<uint, VpnMuxStream> _streams = new();
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly Lock _controlLock = new();
    private readonly LinkedList<VpnMuxStream> _pendingWindowUpdates = new();
    private readonly Queue<uint> _pendingResets = new();
    private readonly Channel<byte> _controlWakeup = Channel.CreateBounded<byte>(new BoundedChannelOptions(1)
    {
        FullMode = BoundedChannelFullMode.DropWrite,
        SingleReader = true,
        SingleWriter = false,
    });
    private readonly Task _controlSendLoopTask;
    private readonly Task _readLoopTask;

    private uint _nextStreamId;
    private long _totalQueuedReceiveBytes;
    private int _activeIncomingHandlers;
    private int _transportDisposed;
    private int _disposed;
    private bool _pongPending;
    private Exception? _fatalFault;

    public VpnTunnelMux(
        Stream transport,
        Func<VpnMuxStream, CancellationToken, Task>? incomingStreamHandler = null,
        bool ownsTransport = true,
        TimeSpan? transportWriteTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(transport);

        _transport = transport;
        _ownsTransport = ownsTransport;
        _incomingStreamHandler = incomingStreamHandler;
        _transportWriteTimeout = transportWriteTimeout is { Ticks: > 0 } customTimeout
            ? customTimeout
            : s_defaultTransportWriteTimeout;
        _controlSendLoopTask = Task.Run(ControlSendLoopAsync);
        _readLoopTask = Task.Run(ReadLoopAsync);
    }

    public bool IsConnected => Volatile.Read(ref _disposed) == 0 && !_readLoopTask.IsCompleted;

    public int ActiveStreamCount => _streams.Count;

    internal int ActiveIncomingHandlerCount => Volatile.Read(ref _activeIncomingHandlers);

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
            stream.DisposeUnregistered();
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
            RemoveStream(streamId, stream);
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
            if (_streams.TryRemove(entry))
            {
                entry.Value.FailFromMux(new IOException("VPN tunnel stream reset."));
                EnqueueResetBestEffort(entry.Key);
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

            using (var waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token))
            {
                await _writeLock.WaitAsync(waitCts.Token).ConfigureAwait(false);
            }

            lockTaken = true;
            cancellationToken.ThrowIfCancellationRequested();
            ThrowIfUnavailable();

            // Once bytes enter the shared multiplexed transport, NEVER cancel with a per-stream token
            // (which would abort mid-frame and desynchronize all other streams). Enforce a bounded
            // transport-only write timeout and fault the mux if a write fails or stalls.
            using var writeTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(_disposeCts.Token);
            writeTimeoutCts.CancelAfter(_transportWriteTimeout);
            try
            {
                await _transport.WriteAsync(header.AsMemory(0, FrameHeaderSize), writeTimeoutCts.Token)
                    .ConfigureAwait(false);
                if (!payload.IsEmpty)
                {
                    await _transport.WriteAsync(payload, writeTimeoutCts.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (!_disposeCts.IsCancellationRequested)
            {
                var timeoutEx = new IOException(
                    $"VPN tunnel multiplexer transport write timed out after {_transportWriteTimeout.TotalSeconds:F0}s.");
                FaultMux(timeoutEx);
                throw timeoutEx;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                if (!_disposeCts.IsCancellationRequested)
                {
                    FaultMux(ex);
                }

                throw;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(header);
            if (lockTaken)
            {
                _writeLock.Release();
            }
        }
    }

    internal void EnqueueWindowUpdateBestEffort(VpnMuxStream stream, int incrementBytes)
    {
        if (incrementBytes <= 0 || Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _fatalFault) is not null)
        {
            return;
        }

        bool signal = false;
        lock (_controlLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || stream.IsTerminated)
            {
                return;
            }

            stream.AddPendingWindowUpdateLocked(incrementBytes);
            if (stream.WindowUpdateNode is null)
            {
                stream.WindowUpdateNode = _pendingWindowUpdates.AddLast(stream);
                signal = true;
            }
        }

        if (signal)
        {
            _controlWakeup.Writer.TryWrite(0);
        }
    }

    internal void DetachPendingWindowUpdate(VpnMuxStream stream)
    {
        lock (_controlLock)
        {
            stream.ClearPendingWindowUpdateLocked();
            if (stream.WindowUpdateNode is LinkedListNode<VpnMuxStream> node)
            {
                _pendingWindowUpdates.Remove(node);
                stream.WindowUpdateNode = null;
            }
        }
    }

    internal void EnqueuePongBestEffort()
    {
        if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _fatalFault) is not null)
        {
            return;
        }

        bool signal = false;
        lock (_controlLock)
        {
            if (!_pongPending)
            {
                _pongPending = true;
                signal = true;
            }
        }

        if (signal)
        {
            _controlWakeup.Writer.TryWrite(0);
        }
    }

    internal void EnqueueResetBestEffort(uint streamId)
    {
        if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _fatalFault) is not null)
        {
            return;
        }

        bool signal = false;
        lock (_controlLock)
        {
            if (_pendingResets.Count < MaxPendingResetFrames)
            {
                _pendingResets.Enqueue(streamId);
                signal = true;
            }
        }

        if (signal)
        {
            _controlWakeup.Writer.TryWrite(0);
        }
    }

    internal void RemoveStream(uint streamId, VpnMuxStream expected)
    {
        _streams.TryRemove(KeyValuePair.Create(streamId, expected));
    }

    private void FaultMux(Exception fault)
    {
        Interlocked.CompareExchange(ref _fatalFault, fault, null);
        try
        {
            _disposeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }

        if (_ownsTransport && Interlocked.Exchange(ref _transportDisposed, 1) == 0)
        {
            try
            {
                _transport.Dispose();
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                // Best-effort transport teardown on fatal fault.
            }
        }
    }

    private async Task ControlSendLoopAsync()
    {
        CancellationToken token = _disposeCts.Token;
        byte[] windowPayload = new byte[4];

        try
        {
            while (await _controlWakeup.Reader.WaitToReadAsync(token).ConfigureAwait(false))
            {
                while (_controlWakeup.Reader.TryRead(out _))
                {
                }

                while (!token.IsCancellationRequested)
                {
                    bool sendPong = false;
                    uint resetStreamId = 0;
                    bool sendReset = false;
                    uint windowStreamId = 0;
                    int windowDelta = 0;

                    lock (_controlLock)
                    {
                        if (_pendingWindowUpdates.First is LinkedListNode<VpnMuxStream> node)
                        {
                            VpnMuxStream target = node.Value;
                            _pendingWindowUpdates.RemoveFirst();
                            target.WindowUpdateNode = null;
                            windowDelta = target.TakePendingWindowUpdateLocked();
                            windowStreamId = target.StreamId;
                            if (windowDelta <= 0 || target.IsTerminated)
                            {
                                continue;
                            }
                        }
                        else if (_pendingResets.Count > 0)
                        {
                            resetStreamId = _pendingResets.Dequeue();
                            sendReset = true;
                        }
                        else if (_pongPending)
                        {
                            _pongPending = false;
                            sendPong = true;
                        }
                        else
                        {
                            break;
                        }
                    }

                    if (windowDelta > 0)
                    {
                        BinaryPrimitives.WriteInt32BigEndian(windowPayload, windowDelta);
                        await SendFrameAsync(VpnMuxFrameType.WindowUpdate, windowStreamId, windowPayload, token)
                            .ConfigureAwait(false);
                    }
                    else if (sendReset)
                    {
                        await SendFrameAsync(VpnMuxFrameType.Reset, resetStreamId, ReadOnlyMemory<byte>.Empty, token)
                            .ConfigureAwait(false);
                    }
                    else if (sendPong)
                    {
                        await SendFrameAsync(VpnMuxFrameType.Pong, 0u, ReadOnlyMemory<byte>.Empty, token)
                            .ConfigureAwait(false);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
        {
            // Transport closing or faulted.
        }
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
                try
                {
                    if (payloadLength > 0)
                    {
                        rentedPayload = ArrayPool<byte>.Shared.Rent(payloadLength);
                        bool payloadRead = await TryReadExactAsync(_transport, rentedPayload, payloadLength, token)
                            .ConfigureAwait(false);
                        if (!payloadRead)
                        {
                            break;
                        }
                    }

                    if (HandleFrame(frameType, streamId, rentedPayload, payloadLength))
                    {
                        rentedPayload = null; // Ownership transferred to target stream receive queue.
                    }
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

    private bool HandleFrame(VpnMuxFrameType type, uint streamId, byte[]? rentedPayload, int payloadLength)
    {
        switch (type)
        {
            case VpnMuxFrameType.Open:
                HandleIncomingOpen(streamId);
                return false;

            case VpnMuxFrameType.OpenAck:
                if (_streams.TryGetValue(streamId, out VpnMuxStream? pending))
                {
                    pending.CompleteOpenAck();
                }

                return false;

            case VpnMuxFrameType.Data:
                if (payloadLength > 0 && rentedPayload is not null)
                {
                    if (_streams.TryGetValue(streamId, out VpnMuxStream? target))
                    {
                        if (target.TryEnqueueIncomingData(rentedPayload, payloadLength))
                        {
                            return true;
                        }

                        // Peer violated flow-control window or stream already closed; reset stream.
                        RemoveStream(streamId, target);
                        target.FailFromMux(new IOException("VPN mux stream receive buffer exceeded."));
                        EnqueueResetBestEffort(streamId);
                    }
                }

                return false;

            case VpnMuxFrameType.HalfClose:
                if (_streams.TryGetValue(streamId, out VpnMuxStream? halfClosed))
                {
                    halfClosed.CompleteRemoteWrite();
                }

                return false;

            case VpnMuxFrameType.Reset:
                if (_streams.TryRemove(streamId, out VpnMuxStream? resetTarget))
                {
                    resetTarget.FailFromMux(
                        new IOException("VPN mux stream reset by peer."),
                        preserveCleanRemoteEof: true);
                }

                return false;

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

                return false;

            case VpnMuxFrameType.Ping:
                EnqueuePongBestEffort();
                return false;

            case VpnMuxFrameType.Pong:
                return false;

            default:
                throw new InvalidDataException($"Unknown VPN mux frame type {(byte)type}.");
        }
    }

    private void HandleIncomingOpen(uint streamId)
    {
        if (streamId == 0 || _incomingStreamHandler is null || _streams.Count >= MaxConcurrentStreams)
        {
            EnqueueResetBestEffort(streamId);
            return;
        }

        if (Interlocked.Increment(ref _activeIncomingHandlers) > MaxConcurrentStreams)
        {
            Interlocked.Decrement(ref _activeIncomingHandlers);
            EnqueueResetBestEffort(streamId);
            return;
        }

        var stream = new VpnMuxStream(this, streamId, isLocallyOpened: false);
        if (!_streams.TryAdd(streamId, stream))
        {
            stream.DisposeUnregistered();
            Interlocked.Decrement(ref _activeIncomingHandlers);
            // Ignore duplicate Open without evicting or resetting the already-live stream.
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                using var streamCts = CancellationTokenSource.CreateLinkedTokenSource(
                    _disposeCts.Token,
                    stream.AbortToken);
                CancellationToken streamToken = streamCts.Token;
                streamToken.ThrowIfCancellationRequested();

                await SendFrameAsync(VpnMuxFrameType.OpenAck, streamId, ReadOnlyMemory<byte>.Empty, streamToken)
                    .ConfigureAwait(false);
                await _incomingStreamHandler(stream, streamToken).ConfigureAwait(false);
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
                try
                {
                    await stream.DisposeAsync().ConfigureAwait(false);
                }
                finally
                {
                    Interlocked.Decrement(ref _activeIncomingHandlers);
                }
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

        _controlWakeup.Writer.TryComplete();

        if (_ownsTransport && Interlocked.Exchange(ref _transportDisposed, 1) == 0)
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

        try
        {
            await _controlSendLoopTask.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
        {
            // Expected on shutdown.
        }

        foreach (KeyValuePair<uint, VpnMuxStream> entry in _streams)
        {
            if (_streams.TryRemove(entry))
            {
                entry.Value.FailFromMux(new ObjectDisposedException(nameof(VpnTunnelMux)));
            }
        }

        lock (_controlLock)
        {
            while (_pendingWindowUpdates.First is LinkedListNode<VpnMuxStream> node)
            {
                VpnMuxStream pending = node.Value;
                _pendingWindowUpdates.RemoveFirst();
                pending.WindowUpdateNode = null;
                pending.ClearPendingWindowUpdateLocked();
            }

            _pendingResets.Clear();
            _pongPending = false;
        }

        // Do not dispose _writeLock here: active stream handlers may still be unwinding SendFrameAsync's
        // finally block; because AvailableWaitHandle is never accessed, SemaphoreSlim owns no OS handle.
        _disposeCts.Dispose();
    }
}

public sealed class VpnMuxStream : Stream
{
    private readonly record struct IncomingChunk(byte[] Buffer, int Length, int ChargedBytes);

    private readonly VpnTunnelMux _mux;
    private readonly uint _streamId;
    private readonly Channel<IncomingChunk> _receiveQueue;
    private readonly TaskCompletionSource _openAckTcs;
    private readonly Lock _receiveQueueLock = new();
    private readonly Lock _sendWindowLock = new();
    private readonly CancellationTokenSource _abortCts = new();

    private TaskCompletionSource _sendWindowAvailable = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _sendWindowBytes = VpnTunnelMux.InitialStreamWindowBytes;
    private int _queuedPayloadBytes;
    private int _queuedChargedBytes;
    private int _queuedChunkCount;
    private int _unreportedConsumedBytes;
    private int _pendingWindowUpdateBytes;
    private IncomingChunk? _currentChunk;
    private int _currentChunkOffset;
    private int _writeClosed;
    private int _remoteClosed;
    private int _disposed;
    private bool _remoteCleanHalfClose;
    private Exception? _fault;
    private Exception? _readFault;

    internal LinkedListNode<VpnMuxStream>? WindowUpdateNode { get; set; }

    internal CancellationToken AbortToken => _abortCts.Token;

    internal bool IsTerminated => Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _fault) is not null;

    internal void AddPendingWindowUpdateLocked(int incrementBytes)
    {
        _pendingWindowUpdateBytes = (int)Math.Min(int.MaxValue / 2L, (long)_pendingWindowUpdateBytes + incrementBytes);
    }

    internal int TakePendingWindowUpdateLocked()
    {
        int value = _pendingWindowUpdateBytes;
        _pendingWindowUpdateBytes = 0;
        return value;
    }

    internal void ClearPendingWindowUpdateLocked()
    {
        _pendingWindowUpdateBytes = 0;
    }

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

    public override bool CanWrite =>
        Volatile.Read(ref _disposed) == 0
        && Volatile.Read(ref _writeClosed) == 0
        && Volatile.Read(ref _fault) is null;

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
        int chargedBytes = rentedBuffer.Length + VpnTunnelMux.PerChunkOverheadBytes;
        lock (_receiveQueueLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _remoteClosed) != 0)
            {
                return false;
            }

            if (_queuedChunkCount >= VpnTunnelMux.MaxQueuedChunksPerStream
                || _queuedPayloadBytes + length > VpnTunnelMux.MaxStreamQueuedPayloadBytes
                || _queuedChargedBytes + chargedBytes > VpnTunnelMux.MaxStreamQueuedChargedBytes)
            {
                return false;
            }

            // Enforce global per-VM memory budget using backing-buffer + chunk overhead bytes.
            if (!_mux.TryReserveReceiveBytes(chargedBytes))
            {
                return false;
            }

            if (!_receiveQueue.Writer.TryWrite(new IncomingChunk(rentedBuffer, length, chargedBytes)))
            {
                _mux.ReleaseReceiveBytes(chargedBytes);
                return false;
            }

            _queuedPayloadBytes += length;
            _queuedChargedBytes += chargedBytes;
            _queuedChunkCount++;
            return true;
        }
    }

    internal void CompleteRemoteWrite()
    {
        lock (_receiveQueueLock)
        {
            if (Interlocked.Exchange(ref _remoteClosed, 1) == 0)
            {
                _remoteCleanHalfClose = true;
                _receiveQueue.Writer.TryComplete();
            }
        }
    }

    internal void FailFromMux(Exception error, bool preserveCleanRemoteEof = false)
    {
        Interlocked.CompareExchange(ref _fault, error, null);
        if (_openAckTcs.TrySetException(error))
        {
            ObserveFaultedTask(_openAckTcs.Task);
        }

        _mux.DetachPendingWindowUpdate(this);

        lock (_receiveQueueLock)
        {
            if (!(preserveCleanRemoteEof && _remoteCleanHalfClose && Volatile.Read(ref _readFault) is null))
            {
                Interlocked.CompareExchange(ref _readFault, error, null);
                Interlocked.Exchange(ref _remoteClosed, 1);
                if (_receiveQueue.Writer.TryComplete(error))
                {
                    ObserveFaultedTask(_receiveQueue.Reader.Completion);
                }

                DrainPendingReceiveChunksLocked();
            }
        }

        lock (_sendWindowLock)
        {
            if (_sendWindowAvailable.TrySetException(error))
            {
                ObserveFaultedTask(_sendWindowAvailable.Task);
            }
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

    private static void ObserveFaultedTask(Task task)
    {
        if (task.IsFaulted)
        {
            _ = task.Exception;
            return;
        }

        _ = task.ContinueWith(
            static t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    internal void DisposeUnregistered()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        lock (_receiveQueueLock)
        {
            _receiveQueue.Writer.TryComplete();
            DrainPendingReceiveChunksLocked();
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

    internal void AddSendWindow(int delta)
    {
        lock (_sendWindowLock)
        {
            _sendWindowBytes = (int)Math.Min(int.MaxValue / 2L, (long)_sendWindowBytes + delta);
            if (_sendWindowBytes > 0)
            {
                _sendWindowAvailable.TrySetResult();
            }
        }
    }

    public async Task ShutdownWriteAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _writeClosed, 1) != 0
            || Volatile.Read(ref _disposed) != 0
            || Volatile.Read(ref _fault) is not null)
        {
            return;
        }

        try
        {
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _abortCts.Token);
            await _mux.SendFrameAsync(VpnMuxFrameType.HalfClose, _streamId, ReadOnlyMemory<byte>.Empty, linkedCts.Token)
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
                    _queuedPayloadBytes = Math.Max(0, _queuedPayloadBytes - toCopy);

                    if (_currentChunkOffset >= active.Length)
                    {
                        ArrayPool<byte>.Shared.Return(active.Buffer);
                        _currentChunk = null;
                        _currentChunkOffset = 0;
                        int releasedCharged = Math.Min(_queuedChargedBytes, active.ChargedBytes);
                        _queuedChargedBytes -= releasedCharged;
                        _queuedChunkCount = Math.Max(0, _queuedChunkCount - 1);
                        if (releasedCharged > 0)
                        {
                            _mux.ReleaseReceiveBytes(releasedCharged);
                        }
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
                Exception? readFault = Volatile.Read(ref _readFault);
                if (readFault is not null)
                {
                    throw new IOException("VPN mux stream failed.", readFault);
                }

                return 0;
            }

            if (!hasNext)
            {
                Exception? readFault = Volatile.Read(ref _readFault);
                if (readFault is not null)
                {
                    throw new IOException("VPN mux stream failed.", readFault);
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

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _abortCts.Token);
        CancellationToken writeToken = linkedCts.Token;

        int offset = 0;
        while (offset < buffer.Length)
        {
            int maxChunk = Math.Min(VpnTunnelMux.MaxFramePayloadBytes, buffer.Length - offset);
            int allowed = await ReserveSendWindowAsync(maxChunk, writeToken).ConfigureAwait(false);
            await _mux.SendFrameAsync(
                VpnMuxFrameType.Data,
                _streamId,
                buffer.Slice(offset, allowed),
                writeToken).ConfigureAwait(false);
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
                _mux.EnqueueWindowUpdateBestEffort(this, toSend);
            }
        }
    }

    private void DrainPendingReceiveChunksLocked()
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

        _queuedPayloadBytes = 0;
        _queuedChunkCount = 0;
        int remainingCharged = _queuedChargedBytes;
        _queuedChargedBytes = 0;
        if (remainingCharged > 0)
        {
            _mux.ReleaseReceiveBytes(remainingCharged);
        }
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _mux.RemoveStream(_streamId, this);
        _mux.DetachPendingWindowUpdate(this);
        bool cleanHalfClose = Volatile.Read(ref _remoteClosed) != 0 && Volatile.Read(ref _writeClosed) != 0;
        if (!cleanHalfClose && Volatile.Read(ref _fault) is null)
        {
            _mux.EnqueueResetBestEffort(_streamId);
        }

        lock (_receiveQueueLock)
        {
            _receiveQueue.Writer.TryComplete();
            DrainPendingReceiveChunksLocked();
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
            _mux.RemoveStream(_streamId, this);
            _mux.DetachPendingWindowUpdate(this);
            bool cleanHalfClose = Volatile.Read(ref _remoteClosed) != 0 && Volatile.Read(ref _writeClosed) != 0;
            if (!cleanHalfClose && Volatile.Read(ref _fault) is null)
            {
                _mux.EnqueueResetBestEffort(_streamId);
            }

            lock (_receiveQueueLock)
            {
                _receiveQueue.Writer.TryComplete();
                DrainPendingReceiveChunksLocked();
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
