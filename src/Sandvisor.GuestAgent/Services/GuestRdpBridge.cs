using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Services;

public sealed class GuestRdpBridge : IAsyncDisposable
{
    private sealed class OwnedTcpClientStream : Stream
    {
        private readonly TcpClient _client;
        private readonly NetworkStream _inner;
        private int _disposed;

        public OwnedTcpClientStream(TcpClient client)
        {
            _client = client;
            _inner = client.GetStream();
        }

        public override bool CanRead => _inner.CanRead;

        public override bool CanSeek => false;

        public override bool CanWrite => _inner.CanWrite;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public void ShutdownSend()
        {
            if (Volatile.Read(ref _disposed) == 0)
            {
                _client.Client.Shutdown(SocketShutdown.Send);
            }
        }

        public override void Flush() => _inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) =>
            _inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) =>
            _inner.Read(buffer, offset, count);

        public override int Read(Span<byte> buffer) =>
            _inner.Read(buffer);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _inner.ReadAsync(buffer, offset, count, cancellationToken);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) =>
            _inner.Write(buffer, offset, count);

        public override void Write(ReadOnlySpan<byte> buffer) =>
            _inner.Write(buffer);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _inner.WriteAsync(buffer, offset, count, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.WriteAsync(buffer, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) =>
            throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0 && disposing)
            {
                _inner.Dispose();
                _client.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    public const int DefaultRdpPort = 3389;

    private const int RelayBufferSize = 65536;

    private readonly int _targetPort;
    private readonly ILogger<GuestRdpBridge>? _logger;
    private readonly GuestSessionKeyStore? _sessionKeyStore;
    private readonly Func<CancellationToken, Task<Stream?>>? _customAcceptAsync;
    private readonly Action? _customStop;
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly ConcurrentDictionary<long, Task> _activeConnections = new();

    private HvSocketListener? _hvSocketListener;
    private TcpListener? _tcpListener;
    private bool _ownsTcpListener;
    private Task? _acceptLoopTask;
    private long _nextConnectionId;
    private int _started;
    private int _disposed;

    public GuestRdpBridge(
        int targetPort = DefaultRdpPort,
        ILogger<GuestRdpBridge>? logger = null,
        GuestSessionKeyStore? sessionKeyStore = null)
    {
        ValidatePort(targetPort);
        _targetPort = targetPort;
        _logger = logger;
        _sessionKeyStore = sessionKeyStore;
    }

    public GuestRdpBridge(
        TcpListener tcpListener,
        int targetPort = DefaultRdpPort,
        bool ownsListener = true,
        ILogger<GuestRdpBridge>? logger = null,
        GuestSessionKeyStore? sessionKeyStore = null)
    {
        ArgumentNullException.ThrowIfNull(tcpListener);
        ValidatePort(targetPort);

        _tcpListener = tcpListener;
        _ownsTcpListener = ownsListener;
        _targetPort = targetPort;
        _logger = logger;
        _sessionKeyStore = sessionKeyStore;
    }

    public GuestRdpBridge(
        Func<CancellationToken, Task<Stream?>> acceptIncomingStreamAsync,
        int targetPort = DefaultRdpPort,
        Action? onStop = null,
        ILogger<GuestRdpBridge>? logger = null,
        GuestSessionKeyStore? sessionKeyStore = null)
    {
        ArgumentNullException.ThrowIfNull(acceptIncomingStreamAsync);
        ValidatePort(targetPort);

        _customAcceptAsync = acceptIncomingStreamAsync;
        _customStop = onStop;
        _targetPort = targetPort;
        _logger = logger;
        _sessionKeyStore = sessionKeyStore;
    }

    public int TargetPort => _targetPort;

    public int? LocalListenPort { get; private set; }

    public bool IsRunning => Volatile.Read(ref _started) != 0 && Volatile.Read(ref _disposed) == 0;

    public int ActiveConnectionCount => _activeConnections.Count;

    public static GuestRdpBridge CreateForTcpLoopback(
        int listenPort = 0,
        int targetPort = DefaultRdpPort,
        ILogger<GuestRdpBridge>? logger = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(listenPort);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(listenPort, ushort.MaxValue);

        var listener = new TcpListener(IPAddress.Loopback, listenPort);
        return new GuestRdpBridge(listener, targetPort, ownsListener: true, logger: logger);
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
        {
            throw new InvalidOperationException("GuestRdpBridge has already been started.");
        }

        try
        {
            if (_tcpListener is not null)
            {
                _tcpListener.Start();
                if (_tcpListener.LocalEndpoint is IPEndPoint endPoint)
                {
                    LocalListenPort = endPoint.Port;
                }

                if (_logger is not null)
                {
                    GuestRdpBridgeLog.StartedTcpListener(_logger, LocalListenPort ?? 0, _targetPort);
                }
            }
            else if (_customAcceptAsync is null)
            {
                _hvSocketListener = new HvSocketListener(
                    HvSocket.HvGuidParent,
                    SandvisorConstants.RdpTunnelServiceId,
                    rejectLoopbackPeers: true);

                if (_logger is not null)
                {
                    GuestRdpBridgeLog.StartedHvSocketListener(
                        _logger,
                        SandvisorConstants.RdpTunnelServiceId,
                        _targetPort);
                }
            }

            _acceptLoopTask = Task.Run(() => AcceptLoopAsync(_shutdownCts.Token));
        }
        catch
        {
            _hvSocketListener?.Dispose();
            _hvSocketListener = null;
            Volatile.Write(ref _started, 0);
            throw;
        }
    }

    public async Task RelayStreamAsync(
        Stream incomingStream,
        bool leaveIncomingOpen = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incomingStream);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        using var tcpClient = new TcpClient();
        tcpClient.NoDelay = true;

        using var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(
            _shutdownCts.Token,
            cancellationToken);

        try
        {
            await tcpClient.ConnectAsync(IPAddress.Loopback, _targetPort, connectionCts.Token).ConfigureAwait(false);

            using CancellationTokenRegistration tcpCloseRegistration = connectionCts.Token.Register(
                static state => ((TcpClient)state!).Close(),
                tcpClient);
            using CancellationTokenRegistration incomingCloseRegistration = leaveIncomingOpen
                ? default
                : connectionCts.Token.Register(
                    static state => ((Stream)state!).Dispose(),
                    incomingStream);

            NetworkStream rdpStream = tcpClient.GetStream();

            Task incomingToRdp = PumpDirectionAsync(
                incomingStream,
                rdpStream,
                onCleanEof: () => TryShutdownTcpSend(tcpClient),
                onError: () => CancelSafely(connectionCts),
                connectionCts.Token);

            Task rdpToIncoming = PumpDirectionAsync(
                rdpStream,
                incomingStream,
                onCleanEof: () =>
                {
                    if (!TryShutdownStreamSend(incomingStream))
                    {
                        CancelSafely(connectionCts);
                    }
                },
                onError: () => CancelSafely(connectionCts),
                connectionCts.Token);

            await Task.WhenAll(incomingToRdp, rdpToIncoming).ConfigureAwait(false);
        }
        finally
        {
            if (!leaveIncomingOpen)
            {
                await incomingStream.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdownCts.CancelAsync().ConfigureAwait(false);

        _hvSocketListener?.Dispose();
        _hvSocketListener = null;

        if (_tcpListener is not null)
        {
            _tcpListener.Stop();
            if (_ownsTcpListener)
            {
                _tcpListener.Dispose();
            }

            _tcpListener = null;
        }

        _customStop?.Invoke();

        if (_acceptLoopTask is not null)
        {
            try
            {
                await _acceptLoopTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected during shutdown.
            }
            catch (ObjectDisposedException)
            {
                // Expected when listener closes during accept.
            }
            catch (SocketException)
            {
                // Expected when listener socket stops during accept.
            }
        }

        Task[] pending = [.. _activeConnections.Values];
        if (pending.Length > 0)
        {
            await Task.WhenAll(pending).ConfigureAwait(false);
        }

        _shutdownCts.Dispose();

        if (_logger is not null)
        {
            GuestRdpBridgeLog.Stopped(_logger);
        }
    }

    private static void ValidatePort(int port)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(port, 0);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, ushort.MaxValue);
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            Stream? incomingStream;
            try
            {
                incomingStream = await AcceptNextStreamAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex)
            {
                if (cancellationToken.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
                {
                    break;
                }

                if (_logger is not null)
                {
                    GuestRdpBridgeLog.AcceptFailed(_logger, ex.SocketErrorCode, ex);
                }

                continue;
            }

            if (incomingStream is null)
            {
                break;
            }

            long connectionId = Interlocked.Increment(ref _nextConnectionId);
            Task relayTask = RunTrackedRelayAsync(connectionId, incomingStream, cancellationToken);
            if (!relayTask.IsCompleted)
            {
                _activeConnections[connectionId] = relayTask;
                if (relayTask.IsCompleted)
                {
                    _activeConnections.TryRemove(connectionId, out _);
                }
            }
        }
    }

    private async Task<Stream?> AcceptNextStreamAsync(CancellationToken cancellationToken)
    {
        if (_hvSocketListener is not null)
        {
            return await _hvSocketListener.AcceptAsync(cancellationToken).ConfigureAwait(false);
        }

        if (_tcpListener is not null)
        {
            TcpClient accepted = await _tcpListener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            accepted.NoDelay = true;
            return new OwnedTcpClientStream(accepted);
        }

        if (_customAcceptAsync is not null)
        {
            return await _customAcceptAsync(cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    private async Task RunTrackedRelayAsync(
        long connectionId,
        Stream incomingStream,
        CancellationToken cancellationToken)
    {
        try
        {
            if (_sessionKeyStore is not null)
            {
                if (_sessionKeyStore.TryGetKey(out byte[]? sessionKey))
                {
                    bool authenticated = await Sandvisor.Core.Protocols.HvSocketChannelAuth
                        .AuthenticateServerAsync(
                            incomingStream,
                            sessionKey,
                            Sandvisor.Core.Protocols.HvSocketAuthChannel.Rdp,
                            cancellationToken: cancellationToken)
                        .ConfigureAwait(false);
                    if (!authenticated)
                    {
                        await incomingStream.DisposeAsync().ConfigureAwait(false);
                        return;
                    }
                }
                else if (_sessionKeyStore.RequireAuthenticatedChannelsForVpnAndRdp)
                {
                    await incomingStream.DisposeAsync().ConfigureAwait(false);
                    return;
                }
            }

            await RelayStreamAsync(incomingStream, leaveIncomingOpen: false, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Expected when bridge shuts down or either side closes.
        }
        catch (IOException)
        {
            // Expected when peer resets the connection.
        }
        catch (SocketException ex)
        {
            if (_logger is not null)
            {
                GuestRdpBridgeLog.RelaySocketError(_logger, connectionId, _targetPort, ex.SocketErrorCode);
            }
        }
        catch (ObjectDisposedException)
        {
            // Expected when socket closes during teardown.
        }
        finally
        {
            _activeConnections.TryRemove(connectionId, out _);
        }
    }

    private static async Task PumpDirectionAsync(
        Stream source,
        Stream destination,
        Action onCleanEof,
        Action onError,
        CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(RelayBufferSize);
        try
        {
            while (true)
            {
                int bytesRead = await source.ReadAsync(buffer.AsMemory(0, RelayBufferSize), cancellationToken)
                    .ConfigureAwait(false);

                if (bytesRead == 0)
                {
                    onCleanEof();
                    break;
                }

                await destination.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken)
                    .ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected when connection is cancelled or torn down.
        }
        catch (IOException)
        {
            onError();
        }
        catch (SocketException)
        {
            onError();
        }
        catch (ObjectDisposedException)
        {
            onError();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static bool TryShutdownStreamSend(Stream stream)
    {
        try
        {
            if (stream is HvSocketStream hvSocketStream)
            {
                hvSocketStream.ShutdownSend();
                return true;
            }

            if (stream is OwnedTcpClientStream ownedTcpStream)
            {
                ownedTcpStream.ShutdownSend();
                return true;
            }

            if (stream is NetworkStream networkStream)
            {
                networkStream.Socket.Shutdown(SocketShutdown.Send);
                return true;
            }
        }
        catch (SocketException)
        {
            return true;
        }
        catch (ObjectDisposedException)
        {
            return true;
        }

        return false;
    }

    private static void TryShutdownTcpSend(TcpClient client)
    {
        try
        {
            client.Client.Shutdown(SocketShutdown.Send);
        }
        catch (SocketException)
        {
            // Socket already closed.
        }
        catch (ObjectDisposedException)
        {
            // Socket already disposed.
        }
    }

    private static void CancelSafely(CancellationTokenSource cts)
    {
        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // CTS already disposed during teardown.
        }
    }
}

internal static partial class GuestRdpBridgeLog
{
    [LoggerMessage(
        EventId = 2001,
        Level = LogLevel.Information,
        Message = "RDP bridge listening on HvSocket service '{ServiceId}' -> 127.0.0.1:{TargetPort}.")]
    internal static partial void StartedHvSocketListener(ILogger logger, Guid serviceId, int targetPort);

    [LoggerMessage(
        EventId = 2002,
        Level = LogLevel.Information,
        Message = "RDP bridge listening on 127.0.0.1:{ListenPort} -> 127.0.0.1:{TargetPort}.")]
    internal static partial void StartedTcpListener(ILogger logger, int listenPort, int targetPort);

    [LoggerMessage(
        EventId = 2003,
        Level = LogLevel.Warning,
        Message = "RDP bridge accept error ({SocketError}).")]
    internal static partial void AcceptFailed(ILogger logger, SocketError socketError, Exception exception);

    [LoggerMessage(
        EventId = 2004,
        Level = LogLevel.Debug,
        Message = "RDP bridge connection {ConnectionId} to 127.0.0.1:{TargetPort} ended with socket error {SocketError}.")]
    internal static partial void RelaySocketError(ILogger logger, long connectionId, int targetPort, SocketError socketError);

    [LoggerMessage(
        EventId = 2005,
        Level = LogLevel.Information,
        Message = "RDP bridge stopped.")]
    internal static partial void Stopped(ILogger logger);
}
