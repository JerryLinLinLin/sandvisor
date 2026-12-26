using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Protocols;

public sealed class LoopbackHvSocketTunnel : IAsyncDisposable
{
    private readonly record struct AllowedProcessEntry(long CreationTicks, string? AllowedUserSid);

    private readonly record struct ActiveTunnelConnection(Task RelayTask, int PeerPid);

    private const int RelayBufferSize = 65536;
    private const int MaxTcpTableRetries = 6;
    private const uint TcpTableHeadroomBytes = 4096;
    private const uint LoopbackAddressNetworkOrder = 0x0100007Fu;

    private readonly Func<CancellationToken, Task<Stream>> _upstreamStreamFactory;
    private readonly Lock _policyLock = new();
    private readonly Dictionary<int, AllowedProcessEntry> _allowedProcessIds = [];
    private readonly string? _authorizedUserSid;
    private readonly bool _allowSameUserSid;
    private readonly Func<int, bool>? _peerProcessValidator;
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly ConcurrentDictionary<long, ActiveTunnelConnection> _activeConnections = new();
    private readonly IDiagnosticSink? _diagnosticSink;

    private TcpListener? _listener;
    private Task? _acceptLoopTask;
    private long _nextConnectionId;
    private long _rejectedConnectionCount;
    private int _started;
    private int _disposed;

    public LoopbackHvSocketTunnel(
        Func<CancellationToken, Task<Stream>> upstreamStreamFactory,
        IReadOnlyCollection<int>? allowedProcessIds = null,
        string? authorizedUserSid = null,
        bool allowSameUserSid = true,
        Func<int, bool>? peerProcessValidator = null,
        IDiagnosticSink? diagnosticSink = null)
    {
        ArgumentNullException.ThrowIfNull(upstreamStreamFactory);

        if (allowedProcessIds is not null)
        {
            foreach (int pid in allowedProcessIds)
            {
                ArgumentOutOfRangeException.ThrowIfNegativeOrZero(pid, nameof(allowedProcessIds));
                long creationTicks = TryGetProcessCreationTimeUtcTicks(pid, out long ticks)
                    ? ticks
                    : 0L;
                _allowedProcessIds[pid] = new AllowedProcessEntry(creationTicks, AllowedUserSid: null);
            }
        }

        if (!string.IsNullOrWhiteSpace(authorizedUserSid))
        {
            var validatedSid = new SecurityIdentifier(authorizedUserSid);
            _authorizedUserSid = validatedSid.Value;
        }

        if (_allowedProcessIds.Count == 0 && _authorizedUserSid is null)
        {
            throw new ArgumentException(
                "At least one allowed process ID or an authorized user SID must be configured.");
        }

        _allowSameUserSid = allowSameUserSid;
        _peerProcessValidator = peerProcessValidator;
        _upstreamStreamFactory = upstreamStreamFactory;
        _diagnosticSink = diagnosticSink;
    }

    public int LocalPort { get; private set; }

    public bool AllowSameUserSid => _allowSameUserSid;

    public bool IsRunning => Volatile.Read(ref _started) != 0 && Volatile.Read(ref _disposed) == 0;

    public int ActiveConnectionCount => _activeConnections.Count;

    public bool HasActiveConnectionOtherThanProcess(int excludedProcessId)
    {
        foreach (ActiveTunnelConnection connection in _activeConnections.Values)
        {
            if (connection.PeerPid != excludedProcessId && !connection.RelayTask.IsCompleted)
            {
                return true;
            }
        }

        return false;
    }

    public long RejectedConnectionCount => Interlocked.Read(ref _rejectedConnectionCount);

    public static LoopbackHvSocketTunnel CreateForHvSocket(
        Guid vmId,
        Guid serviceId,
        IReadOnlyCollection<int>? allowedProcessIds = null,
        string? authorizedUserSid = null,
        bool allowSameUserSid = true,
        Func<int, bool>? peerProcessValidator = null,
        Func<byte[]?>? sessionKeyProvider = null,
        HvSocketAuthChannel authChannel = HvSocketAuthChannel.Rdp,
        IDiagnosticSink? diagnosticSink = null)
    {
        return new LoopbackHvSocketTunnel(
            async ct =>
            {
                HvSocketStream stream = await HvSocketClient.ConnectAsync(vmId, serviceId, ct).ConfigureAwait(false);
                byte[]? sessionKey = sessionKeyProvider?.Invoke();
                if (sessionKey is not null)
                {
                    try
                    {
                        await HvSocketChannelAuth.AuthenticateClientAsync(
                            stream,
                            sessionKey,
                            authChannel,
                            cancellationToken: ct).ConfigureAwait(false);
                    }
                    catch
                    {
                        await stream.DisposeAsync().ConfigureAwait(false);
                        throw;
                    }
                }

                return stream;
            },
            allowedProcessIds,
            authorizedUserSid,
            allowSameUserSid,
            peerProcessValidator,
            diagnosticSink);
    }

    public static string GetCurrentUserSid()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value
            ?? throw new InvalidOperationException("Unable to determine the current Windows user SID.");
    }

    public static unsafe bool TryResolveLoopbackPeerPid(
        int clientLocalPort,
        int serverLocalPort,
        out int owningProcessId)
    {
        owningProcessId = 0;
        if (clientLocalPort is <= 0 or > ushort.MaxValue || serverLocalPort is <= 0 or > ushort.MaxValue)
        {
            return false;
        }

        ushort expectedClientPort = (ushort)clientLocalPort;
        ushort expectedServerPort = (ushort)serverLocalPort;

        uint requiredSize = 0;
        uint probeResult = LoopbackTunnelNative.GetExtendedTcpTable(
            null,
            ref requiredSize,
            order: 0,
            LoopbackTunnelNative.AfInet,
            LoopbackTunnelNative.TcpTableOwnerPidAll,
            reserved: 0);

        if (probeResult != LoopbackTunnelNative.ErrorInsufficientBuffer
            && probeResult != LoopbackTunnelNative.ErrorSuccess)
        {
            return false;
        }

        uint bufferSize = requiredSize + TcpTableHeadroomBytes;

        for (int attempt = 0; attempt < MaxTcpTableRetries; attempt++)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(checked((int)bufferSize));
            try
            {
                uint currentSize = bufferSize;
                fixed (byte* bufferPtr = buffer)
                {
                    uint result = LoopbackTunnelNative.GetExtendedTcpTable(
                        bufferPtr,
                        ref currentSize,
                        order: 0,
                        LoopbackTunnelNative.AfInet,
                        LoopbackTunnelNative.TcpTableOwnerPidAll,
                        reserved: 0);

                    if (result == LoopbackTunnelNative.ErrorInsufficientBuffer)
                    {
                        bufferSize = currentSize + TcpTableHeadroomBytes;
                        continue;
                    }

                    if (result != LoopbackTunnelNative.ErrorSuccess)
                    {
                        return false;
                    }

                    if (currentSize < sizeof(uint))
                    {
                        return false;
                    }

                    uint entryCount = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(0, sizeof(uint)));
                    int rowSize = Unsafe.SizeOf<LoopbackTunnelNative.MibTcpRowOwnerPid>();
                    uint maxEntries = (currentSize - sizeof(uint)) / (uint)rowSize;
                    int count = checked((int)Math.Min(entryCount, maxEntries));

                    LoopbackTunnelNative.MibTcpRowOwnerPid* rows =
                        (LoopbackTunnelNative.MibTcpRowOwnerPid*)(bufferPtr + sizeof(uint));

                    for (int i = 0; i < count; i++)
                    {
                        LoopbackTunnelNative.MibTcpRowOwnerPid row = rows[i];

                        if (row.State is LoopbackTunnelNative.MibTcpStateClosed
                            or LoopbackTunnelNative.MibTcpStateListen
                            or LoopbackTunnelNative.MibTcpStateTimeWait
                            or LoopbackTunnelNative.MibTcpStateDeleteTcb)
                        {
                            continue;
                        }

                        if (row.LocalAddr != LoopbackAddressNetworkOrder
                            || row.RemoteAddr != LoopbackAddressNetworkOrder)
                        {
                            continue;
                        }

                        if (DecodeNetworkPort(row.LocalPort) == expectedClientPort
                            && DecodeNetworkPort(row.RemotePort) == expectedServerPort)
                        {
                            owningProcessId = checked((int)row.OwningPid);
                            return true;
                        }
                    }

                    return false;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        return false;
    }

    public static unsafe bool TryGetProcessUserSid(int processId, out string? userSid)
    {
        userSid = null;
        if (processId <= 0)
        {
            return false;
        }

        using SafeTunnelWin32Handle processHandle = LoopbackTunnelNative.OpenProcess(
            LoopbackTunnelNative.ProcessQueryLimitedInformation,
            inheritHandle: 0,
            (uint)processId);

        if (processHandle.IsInvalid)
        {
            return false;
        }

        int tokenOpened = LoopbackTunnelNative.OpenProcessToken(
            processHandle,
            LoopbackTunnelNative.TokenQuery,
            out SafeTunnelWin32Handle tokenHandle);

        using (tokenHandle)
        {
            if (tokenOpened == 0 || tokenHandle.IsInvalid)
            {
                return false;
            }

            _ = LoopbackTunnelNative.GetTokenInformation(
                tokenHandle,
                LoopbackTunnelNative.TokenUserClass,
                null,
                0,
                out uint requiredLength);

            if (requiredLength < (uint)sizeof(nint))
            {
                return false;
            }

            byte[] buffer = ArrayPool<byte>.Shared.Rent(checked((int)requiredLength));
            try
            {
                fixed (byte* bufferPtr = buffer)
                {
                    int success = LoopbackTunnelNative.GetTokenInformation(
                        tokenHandle,
                        LoopbackTunnelNative.TokenUserClass,
                        bufferPtr,
                        requiredLength,
                        out _);

                    if (success == 0)
                    {
                        return false;
                    }

                    nint sidPointer = *(nint*)bufferPtr;
                    if (sidPointer == 0)
                    {
                        return false;
                    }

                    var sid = new SecurityIdentifier(sidPointer);
                    userSid = sid.Value;
                    return true;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
    }

    public bool AllowProcessId(int processId, string? allowedUserSid = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(processId);

        string? normalizedSid = null;
        if (!string.IsNullOrWhiteSpace(allowedUserSid))
        {
            normalizedSid = new SecurityIdentifier(allowedUserSid.Trim()).Value;
        }

        long creationTicks = TryGetProcessCreationTimeUtcTicks(processId, out long ticks) ? ticks : 0L;
        lock (_policyLock)
        {
            _allowedProcessIds[processId] = new AllowedProcessEntry(creationTicks, normalizedSid);
        }

        return creationTicks > 0L;
    }

    public bool RevokeProcessId(int processId)
    {
        lock (_policyLock)
        {
            return _allowedProcessIds.Remove(processId);
        }
    }

    private static bool TryGetProcessCreationTimeUtcTicks(int processId, out long creationTimeUtcTicks)
    {
        creationTimeUtcTicks = 0L;
        if (processId <= 0)
        {
            return false;
        }

        using SafeKernelHandle processHandle = PipeSecurityNative.OpenProcess(
            PipeSecurityNative.ProcessQueryLimitedInformation,
            bInheritHandle: false,
            (uint)processId);
        if (processHandle.IsInvalid)
        {
            return false;
        }

        if (!PipeSecurityNative.GetProcessTimes(
                processHandle,
                out FILETIME creationTime,
                out _,
                out _,
                out _))
        {
            return false;
        }

        long raw = ((long)creationTime.dwHighDateTime << 32) | creationTime.dwLowDateTime;
        if (raw <= 0)
        {
            return false;
        }

        creationTimeUtcTicks = raw;
        return true;
    }

    private bool TryMatchAllowedProcessId(int callerPid, out string? entryAllowedSid)
    {
        entryAllowedSid = null;
        AllowedProcessEntry recorded;
        lock (_policyLock)
        {
            if (!_allowedProcessIds.TryGetValue(callerPid, out recorded))
            {
                return false;
            }
        }

        if (recorded.CreationTicks > 0
            && TryGetProcessCreationTimeUtcTicks(callerPid, out long currentTicks)
            && currentTicks == recorded.CreationTicks)
        {
            entryAllowedSid = recorded.AllowedUserSid;
            return true;
        }

        // Prune stale/recycled PID entries (or sentinel 0L entries) and fall through to _peerProcessValidator.
        lock (_policyLock)
        {
            if (_allowedProcessIds.TryGetValue(callerPid, out AllowedProcessEntry existing)
                && existing == recorded)
            {
                _allowedProcessIds.Remove(callerPid);
            }
        }

        return false;
    }

    public int Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
        {
            throw new InvalidOperationException("LoopbackHvSocketTunnel has already been started.");
        }

        var listener = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            listener.Start();
            LocalPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            _listener = listener;
            _acceptLoopTask = Task.Run(() => AcceptLoopAsync(_shutdownCts.Token));
            return LocalPort;
        }
        catch
        {
            listener.Dispose();
            Volatile.Write(ref _started, 0);
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdownCts.CancelAsync().ConfigureAwait(false);
        try
        {
            _listener?.Stop();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Expected during tunnel shutdown.
        }

        if (_acceptLoopTask is not null)
        {
            try
            {
                await _acceptLoopTask.ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Expected during tunnel shutdown.
            }
        }

        var pendingConnections = new List<Task>(_activeConnections.Count);
        foreach (ActiveTunnelConnection connection in _activeConnections.Values)
        {
            pendingConnections.Add(connection.RelayTask);
        }

        if (pendingConnections.Count > 0)
        {
            await Task.WhenAll(pendingConnections).ConfigureAwait(false);
        }

        _listener?.Dispose();
        _shutdownCts.Dispose();
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        TcpListener listener = _listener!;

        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                if (cancellationToken.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
                {
                    break;
                }

                continue;
            }

            if (!IsAuthorizedClient(client, out int callerPid, out string? rejectReason))
            {
                Interlocked.Increment(ref _rejectedConnectionCount);
                _diagnosticSink?.LogWarning(
                    "RdpTunnel",
                    $"Rejected unauthorized loopback RDP tunnel client on port {LocalPort}: {rejectReason ?? "policy denied"}.");
                client.Dispose();
                continue;
            }

            client.NoDelay = true;
            long connectionId = Interlocked.Increment(ref _nextConnectionId);
            var completionTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _activeConnections[connectionId] = new ActiveTunnelConnection(completionTcs.Task, callerPid);
            _ = RunConnectionRelayAsync(connectionId, client, completionTcs, cancellationToken);
        }
    }

    private bool IsAuthorizedClient(TcpClient client, out int callerPid, out string? rejectReason)
    {
        callerPid = 0;
        rejectReason = null;
        if (client.Client.RemoteEndPoint is not IPEndPoint remoteEndPoint
            || !IPAddress.Loopback.Equals(remoteEndPoint.Address))
        {
            rejectReason = "non-loopback remote endpoint";
            return false;
        }

        if (!TryResolveLoopbackPeerPid(remoteEndPoint.Port, LocalPort, out callerPid))
        {
            rejectReason = string.Create(CultureInfo.InvariantCulture, $"failed to resolve peer PID for port {remoteEndPoint.Port}");
            return false;
        }

        bool matchedAllowlist = TryMatchAllowedProcessId(callerPid, out string? entryAllowedSid);
        if (matchedAllowlist && entryAllowedSid is not null)
        {
            // Explicit per-PID SID binding (used for service-spawned helpers across multi-admin
            // maintenance reuse): fail closed immediately on SID mismatch without falling through.
            if (!TryGetProcessUserSid(callerPid, out string? explicitCallerSid)
                || explicitCallerSid is null
                || !string.Equals(explicitCallerSid, entryAllowedSid, StringComparison.OrdinalIgnoreCase))
            {
                rejectReason = string.Create(CultureInfo.InvariantCulture, $"PID {callerPid} SID mismatch");
                return false;
            }

            return true;
        }

        // Always verify user SID before considering unscoped PIDs so a recycled PID owned by another
        // account can never bypass SID isolation.
        if (_authorizedUserSid is not null)
        {
            if (!TryGetProcessUserSid(callerPid, out string? callerSid)
                || callerSid is null
                || !string.Equals(callerSid, _authorizedUserSid, StringComparison.OrdinalIgnoreCase))
            {
                rejectReason = string.Create(CultureInfo.InvariantCulture, $"PID {callerPid} SID mismatch");
                return false;
            }

            if (_allowSameUserSid)
            {
                return true;
            }

            if (matchedAllowlist)
            {
                return true;
            }

            if (_peerProcessValidator is not null && _peerProcessValidator(callerPid))
            {
                return true;
            }

            rejectReason = string.Create(CultureInfo.InvariantCulture, $"PID {callerPid} not in allowlist");
            return false;
        }

        if (matchedAllowlist)
        {
            return true;
        }

        if (_peerProcessValidator is not null && _peerProcessValidator(callerPid))
        {
            return true;
        }

        rejectReason = string.Create(CultureInfo.InvariantCulture, $"PID {callerPid} not in allowlist");
        return false;
    }

    private async Task RunConnectionRelayAsync(
        long connectionId,
        TcpClient client,
        TaskCompletionSource completionTcs,
        CancellationToken shutdownToken)
    {
        try
        {
            using (client)
            using (var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken))
            await using (Stream upstream = await _upstreamStreamFactory(connectionCts.Token).ConfigureAwait(false))
            using (CancellationTokenRegistration closeRegistration = connectionCts.Token.Register(
                static state => ((TcpClient)state!).Close(),
                client))
            {
                NetworkStream downstream = client.GetStream();

                Task downstreamToUpstream = PumpDirectionAsync(
                    downstream,
                    upstream,
                    onCleanEof: () =>
                    {
                        if (!TryShutdownUpstreamSend(upstream))
                        {
                            connectionCts.Cancel();
                        }
                    },
                    onError: () => connectionCts.Cancel(),
                    connectionCts.Token);

                Task upstreamToDownstream = PumpDirectionAsync(
                    upstream,
                    downstream,
                    onCleanEof: () => TryShutdownTcpSend(client),
                    onError: () => connectionCts.Cancel(),
                    connectionCts.Token);

                await Task.WhenAll(downstreamToUpstream, upstreamToDownstream).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected when either side closes or tunnel shuts down.
        }
        catch (IOException ex)
        {
            if (_diagnosticSink?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
            {
                _diagnosticSink.LogDebug(
                    "RdpTunnel",
                    string.Create(CultureInfo.InvariantCulture, $"Tunnel port={LocalPort} conn={connectionId} I/O closed: {ex.Message}"));
            }
        }
        catch (SocketException ex)
        {
            if (_diagnosticSink?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
            {
                _diagnosticSink.LogDebug(
                    "RdpTunnel",
                    string.Create(CultureInfo.InvariantCulture, $"Tunnel port={LocalPort} conn={connectionId} socket closed ({ex.SocketErrorCode}): {ex.Message}"));
            }
        }
        catch (ObjectDisposedException)
        {
            // Expected when socket closes during teardown.
        }
        finally
        {
            _activeConnections.TryRemove(connectionId, out _);
            completionTcs.TrySetResult();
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
            // Peer closed or tunnel cancelled.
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

    private static bool TryShutdownUpstreamSend(Stream upstream)
    {
        try
        {
            if (upstream is HvSocketStream hvSocketStream)
            {
                hvSocketStream.ShutdownSend();
                return true;
            }

            if (upstream is NetworkStream networkStream)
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

    private static ushort DecodeNetworkPort(uint rawPort)
    {
        return BinaryPrimitives.ReverseEndianness((ushort)(rawPort & 0xFFFFu));
    }
}

internal sealed class SafeTunnelWin32Handle : SafeHandle
{
    public SafeTunnelWin32Handle()
        : base(0, ownsHandle: true)
    {
    }

    public override bool IsInvalid => handle == 0 || handle == -1;

    protected override bool ReleaseHandle()
    {
        return LoopbackTunnelNative.CloseHandle(handle) != 0;
    }
}

internal static unsafe partial class LoopbackTunnelNative
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    internal const uint AfInet = 2;
    internal const int TcpTableOwnerPidAll = 5;
    internal const uint MibTcpStateClosed = 1;
    internal const uint MibTcpStateListen = 2;
    internal const uint MibTcpStateTimeWait = 11;
    internal const uint MibTcpStateDeleteTcb = 12;
    internal const uint ErrorSuccess = 0;
    internal const uint ErrorInsufficientBuffer = 122;
    internal const uint ProcessQueryLimitedInformation = 0x1000;
    internal const uint TokenQuery = 0x0008;
    internal const uint TokenUserClass = 1;

    [LibraryImport("iphlpapi.dll", EntryPoint = "GetExtendedTcpTable")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetExtendedTcpTable(
        byte* tcpTable,
        ref uint size,
        int order,
        uint addressFamily,
        int tableClass,
        uint reserved);

    [LibraryImport("kernel32.dll", EntryPoint = "OpenProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeTunnelWin32Handle OpenProcess(
        uint desiredAccess,
        int inheritHandle,
        uint processId);

    [LibraryImport("kernel32.dll", EntryPoint = "CloseHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int CloseHandle(nint handle);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int OpenProcessToken(
        SafeTunnelWin32Handle processHandle,
        uint desiredAccess,
        out SafeTunnelWin32Handle tokenHandle);

    [LibraryImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetTokenInformation(
        SafeTunnelWin32Handle tokenHandle,
        uint tokenInformationClass,
        byte* tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);
}
