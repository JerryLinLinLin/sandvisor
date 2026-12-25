using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Services;

public sealed partial class GuestRdpBridge : IAsyncDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct MibTcp6RowOwnerPid
    {
        public fixed byte LocalAddr[16];
        public uint LocalScopeId;
        public uint LocalPort;
        public fixed byte RemoteAddr[16];
        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public uint OwningPid;
    }

    private const uint AfInet = 2u;
    private const uint AfInet6 = 23u;
    private const uint TcpTableOwnerPidListener = 3u;
    private const uint MibTcpStateListen = 2u;
    private const uint ErrorSuccess = 0u;
    private const uint ErrorInsufficientBuffer = 122u;
    private const uint MaxTcpTableBufferBytes = 16u * 1024u * 1024u;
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

    /// <summary>
    /// Queries the kernel TCP listener table via <c>GetExtendedTcpTable</c> without opening any
    /// sockets, returning <see langword="true"/> when a listener accepts IPv4 loopback connections
    /// on <paramref name="targetPort"/> (<c>0.0.0.0</c>, <c>127.0.0.1</c>, or dual-stack <c>[::]</c>).
    /// </summary>
    internal static unsafe bool IsPortListening(int targetPort)
    {
        if (!OperatingSystem.IsWindows() || targetPort <= 0 || targetPort > ushort.MaxValue)
        {
            return false;
        }

        if (sizeof(MibTcpRowOwnerPid) != 24 || sizeof(MibTcp6RowOwnerPid) != 56)
        {
            return false;
        }

        return IsIpv4PortListening(targetPort) || IsIpv6WildcardPortListening(targetPort);
    }

    private static unsafe bool IsIpv4PortListening(int targetPort)
    {
        byte[]? table = QueryTcpListenerTable(AfInet);
        if (table is null || table.Length < sizeof(uint))
        {
            return false;
        }

        fixed (byte* bufferPtr = table)
        {
            uint rowCount = *(uint*)bufferPtr;
            int maxRows = (table.Length - sizeof(uint)) / sizeof(MibTcpRowOwnerPid);
            int count = (int)Math.Min(rowCount, (uint)maxRows);
            MibTcpRowOwnerPid* rows = (MibTcpRowOwnerPid*)(bufferPtr + sizeof(uint));

            for (int i = 0; i < count; i++)
            {
                MibTcpRowOwnerPid row = rows[i];
                if (row.State != MibTcpStateListen)
                {
                    continue;
                }

                if (DecodeNetworkOrderPort(row.LocalPort) != targetPort)
                {
                    continue;
                }

                // LocalAddr is stored in network byte order in the low 4 bytes:
                // 0.0.0.0 -> 0x00000000; 127.0.0.1 -> bytes [127, 0, 0, 1] -> 0x0100007F on little-endian.
                if (row.LocalAddr == 0u || IsIpv4LoopbackNetworkOrder(row.LocalAddr))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static unsafe bool IsIpv6WildcardPortListening(int targetPort)
    {
        byte[]? table = QueryTcpListenerTable(AfInet6);
        if (table is null || table.Length < sizeof(uint))
        {
            return false;
        }

        fixed (byte* bufferPtr = table)
        {
            uint rowCount = *(uint*)bufferPtr;
            int maxRows = (table.Length - sizeof(uint)) / sizeof(MibTcp6RowOwnerPid);
            int count = (int)Math.Min(rowCount, (uint)maxRows);
            MibTcp6RowOwnerPid* rows = (MibTcp6RowOwnerPid*)(bufferPtr + sizeof(uint));

            for (int i = 0; i < count; i++)
            {
                MibTcp6RowOwnerPid* row = &rows[i];
                if (row->State != MibTcpStateListen)
                {
                    continue;
                }

                if (DecodeNetworkOrderPort(row->LocalPort) != targetPort)
                {
                    continue;
                }

                // Accept all-zero dual-stack wildcard (::) and IPv4-mapped 0.0.0.0/127.0.0.1;
                // explicitly reject pure IPv6 loopback (::1) because GuestRdpBridge dials IPv4 127.0.0.1.
                ReadOnlySpan<byte> addr = new(row->LocalAddr, 16);
                if (IsAllZeroIpv6(addr) || IsIpv4MappedWildcardOrLoopback(addr))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static unsafe byte[]? QueryTcpListenerTable(uint addressFamily)
    {
        uint bufferSize = 0;
        uint status = NativeMethods.GetExtendedTcpTable(
            tcpTable: null,
            ref bufferSize,
            sort: false,
            addressFamily,
            TcpTableOwnerPidListener,
            reserved: 0u);

        if (status != ErrorInsufficientBuffer || bufferSize < sizeof(uint) || bufferSize > MaxTcpTableBufferBytes)
        {
            return null;
        }

        for (int attempt = 0; attempt < 3; attempt++)
        {
            byte[] buffer = new byte[bufferSize];
            uint size = bufferSize;
            fixed (byte* ptr = buffer)
            {
                status = NativeMethods.GetExtendedTcpTable(
                    ptr,
                    ref size,
                    sort: false,
                    addressFamily,
                    TcpTableOwnerPidListener,
                    reserved: 0u);
            }

            if (status == ErrorSuccess)
            {
                return buffer;
            }

            if (status != ErrorInsufficientBuffer || size < sizeof(uint) || size > MaxTcpTableBufferBytes)
            {
                return null;
            }

            bufferSize = size;
        }

        return null;
    }

    private static int DecodeNetworkOrderPort(uint rawPort) =>
        ((int)(rawPort & 0xFFu) << 8) | (int)((rawPort >> 8) & 0xFFu);

    private static bool IsIpv4LoopbackNetworkOrder(uint networkOrderAddr) =>
        (networkOrderAddr & 0xFFu) == 127u
        && ((networkOrderAddr >> 8) & 0xFFu) == 0u
        && ((networkOrderAddr >> 16) & 0xFFu) == 0u
        && ((networkOrderAddr >> 24) & 0xFFu) == 1u;

    private static bool IsAllZeroIpv6(ReadOnlySpan<byte> addr)
    {
        for (int i = 0; i < addr.Length; i++)
        {
            if (addr[i] != 0)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsIpv4MappedWildcardOrLoopback(ReadOnlySpan<byte> addr)
    {
        if (addr.Length != 16)
        {
            return false;
        }

        for (int i = 0; i < 10; i++)
        {
            if (addr[i] != 0)
            {
                return false;
            }
        }

        if (addr[10] != 0xFF || addr[11] != 0xFF)
        {
            return false;
        }

        return (addr[12] == 0 && addr[13] == 0 && addr[14] == 0 && addr[15] == 0)
            || (addr[12] == 127 && addr[13] == 0 && addr[14] == 0 && addr[15] == 1);
    }

    private static unsafe partial class NativeMethods
    {
        [LibraryImport("iphlpapi.dll", EntryPoint = "GetExtendedTcpTable")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint GetExtendedTcpTable(
            void* tcpTable,
            ref uint size,
            [MarshalAs(UnmanagedType.Bool)] bool sort,
            uint ipVersion,
            uint tableClass,
            uint reserved);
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
