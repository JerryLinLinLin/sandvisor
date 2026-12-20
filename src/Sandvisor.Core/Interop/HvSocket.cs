using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Sandvisor.Core.Interop;

[StructLayout(LayoutKind.Sequential)]
public struct SOCKADDR_HV
{
    public ushort Family;
    public ushort Reserved;
    public Guid VmId;
    public Guid ServiceId;
}

public sealed class SafeSocketHandle : SafeHandle
{
    public SafeSocketHandle()
        : base(-1, ownsHandle: true)
    {
    }

    public SafeSocketHandle(nint existingHandle, bool ownsHandle = true)
        : base(-1, ownsHandle)
    {
        SetHandle(existingHandle);
    }

    public override bool IsInvalid => handle == -1 || handle == 0;

    protected override bool ReleaseHandle()
    {
        return Winsock2.CloseSocket(handle) == 0;
    }
}

internal sealed class SafeWsaEventHandle : SafeHandle
{
    public SafeWsaEventHandle()
        : base(nint.Zero, ownsHandle: true)
    {
    }

    public SafeWsaEventHandle(nint existingHandle, bool ownsHandle = true)
        : base(nint.Zero, ownsHandle)
    {
        SetHandle(existingHandle);
    }

    public override bool IsInvalid => handle == nint.Zero || handle == -1;

    public void TrySet()
    {
        bool refAdded = false;
        try
        {
            DangerousAddRef(ref refAdded);
            _ = Winsock2.WsaSetEvent(DangerousGetHandle());
        }
        catch (ObjectDisposedException)
        {
            // Event already disposed during teardown.
        }
        finally
        {
            if (refAdded)
            {
                DangerousRelease();
            }
        }
    }

    public void TryReset()
    {
        bool refAdded = false;
        try
        {
            DangerousAddRef(ref refAdded);
            _ = Winsock2.WsaResetEvent(DangerousGetHandle());
        }
        catch (ObjectDisposedException)
        {
            // Event already disposed during teardown.
        }
        finally
        {
            if (refAdded)
            {
                DangerousRelease();
            }
        }
    }

    protected override bool ReleaseHandle()
    {
        return Winsock2.WsaCloseEvent(handle);
    }
}

public static class HvSocket
{
    public const int AF_HYPERV = 34;
    public const int SOCK_STREAM = 1;
    public const int HV_PROTOCOL_RAW = 1;
    public const int HVSOCKET_CONNECT_TIMEOUT = 0x01;
    public const int HVSOCKET_CONNECT_TIMEOUT_MAX = 300000;
    public const int HVSOCKET_CONNECTED_SUSPEND = 0x04;
    public const int HVSOCKET_HIGH_VTL = 0x08;

    private const string GuestCommunicationServicesKeyPath =
        @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices";
    private const string ElementNameValueName = "ElementName";
    private const ushort WinsockVersion22 = 0x0202;

    public static readonly Guid HvGuidZero = Guid.Empty;
    public static readonly Guid HvGuidWildcard = Guid.Empty;
    public static readonly Guid HvGuidBroadcast = new("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF");
    public static readonly Guid HvGuidChildren = new("90DB8B89-0D35-4F79-8CE9-49EA0AC8B7CD");
    public static readonly Guid HvGuidLoopback = new("E0E16197-DD56-4A10-9195-5EE7A155A838");
    public static readonly Guid HvGuidParent = new("A42E7CDA-D03F-480C-9CC2-A4DE20ABB878");

    private static readonly Lock s_winsockInitLock = new();
    private static bool s_winsockInitialized;

    public static unsafe void EnsureWinsockInitialized()
    {
        if (Volatile.Read(ref s_winsockInitialized))
        {
            return;
        }

        lock (s_winsockInitLock)
        {
            if (s_winsockInitialized)
            {
                return;
            }

            byte* wsaData = stackalloc byte[512];
            int error = Winsock2.WsaStartup(WinsockVersion22, wsaData);
            if (error != 0)
            {
                throw new SocketException(error);
            }

            Volatile.Write(ref s_winsockInitialized, true);
        }
    }

    public static void RegisterGuestCommunicationService(Guid serviceId, string elementName)
    {
        if (serviceId == Guid.Empty)
        {
            throw new ArgumentException("Service ID must be a non-empty GUID.", nameof(serviceId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(elementName);

        string subKeyPath = $@"{GuestCommunicationServicesKeyPath}\{serviceId.ToString("D").ToUpperInvariant()}";

        using (RegistryKey? existingKey = Registry.LocalMachine.OpenSubKey(subKeyPath, writable: false))
        {
            if (existingKey?.GetValue(ElementNameValueName) is string existingName
                && string.Equals(existingName, elementName, StringComparison.Ordinal))
            {
                return;
            }
        }

        using RegistryKey serviceKey = Registry.LocalMachine.CreateSubKey(subKeyPath, writable: true)
            ?? throw new InvalidOperationException(
                $"Failed to create or open Hyper-V GuestCommunicationServices key '{subKeyPath}'.");

        serviceKey.SetValue(ElementNameValueName, elementName, RegistryValueKind.String);
    }

    public static bool IsGuestCommunicationServiceRegistered(Guid serviceId)
    {
        if (serviceId == Guid.Empty)
        {
            return false;
        }

        string subKeyPath = $@"{GuestCommunicationServicesKeyPath}\{serviceId.ToString("D").ToUpperInvariant()}";
        using RegistryKey? existingKey = Registry.LocalMachine.OpenSubKey(subKeyPath, writable: false);
        return existingKey is not null;
    }

    public static void UnregisterGuestCommunicationService(Guid serviceId)
    {
        UnregisterGuestCommunicationService(Registry.LocalMachine, GuestCommunicationServicesKeyPath, serviceId);
    }

    internal static void UnregisterGuestCommunicationService(
        RegistryKey rootHive,
        string baseKeyPath,
        Guid serviceId)
    {
        ArgumentNullException.ThrowIfNull(rootHive);
        ArgumentException.ThrowIfNullOrWhiteSpace(baseKeyPath);
        if (serviceId == Guid.Empty)
        {
            throw new ArgumentException("Service ID must be a non-empty GUID.", nameof(serviceId));
        }

        string subKeyPath = $@"{baseKeyPath.Trim('\\')}\{serviceId.ToString("D").ToUpperInvariant()}";
        rootHive.DeleteSubKeyTree(subKeyPath, throwOnMissingSubKey: false);
    }

    internal static SafeSocketHandle CreateRawHvSocket()
    {
        EnsureWinsockInitialized();

        nint rawSocket = Winsock2.Socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW);
        if (rawSocket == Winsock2.InvalidSocket)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new SocketException(error);
        }

        return new SafeSocketHandle(rawSocket, ownsHandle: true);
    }

    internal static SafeWsaEventHandle CreateWsaEvent()
    {
        EnsureWinsockInitialized();

        nint rawEvent = Winsock2.WsaCreateEvent();
        if (rawEvent == nint.Zero || rawEvent == -1)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new SocketException(error);
        }

        return new SafeWsaEventHandle(rawEvent, ownsHandle: true);
    }

    internal static void BindNetworkEvents(
        SafeSocketHandle socket,
        SafeWsaEventHandle eventHandle,
        int networkEvents)
    {
        int result = Winsock2.WsaEventSelect(socket, eventHandle, networkEvents);
        if (result == Winsock2.SocketError)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new SocketException(error);
        }
    }

    internal static unsafe uint WaitForEvents(
        SafeWsaEventHandle event0,
        SafeWsaEventHandle? event1,
        SafeWsaEventHandle? event2,
        SafeWsaEventHandle? event3,
        uint timeoutMilliseconds)
    {
        nint* handles = stackalloc nint[4];
        bool ref0 = false;
        bool ref1 = false;
        bool ref2 = false;
        bool ref3 = false;

        try
        {
            uint count = 0;

            event0.DangerousAddRef(ref ref0);
            handles[count++] = event0.DangerousGetHandle();

            if (event1 is not null)
            {
                event1.DangerousAddRef(ref ref1);
                handles[count++] = event1.DangerousGetHandle();
            }

            if (event2 is not null)
            {
                event2.DangerousAddRef(ref ref2);
                handles[count++] = event2.DangerousGetHandle();
            }

            if (event3 is not null)
            {
                event3.DangerousAddRef(ref ref3);
                handles[count++] = event3.DangerousGetHandle();
            }

            return Winsock2.WsaWaitForMultipleEvents(
                count,
                handles,
                waitAll: false,
                timeoutMilliseconds,
                alertable: false);
        }
        finally
        {
            if (ref3)
            {
                event3!.DangerousRelease();
            }

            if (ref2)
            {
                event2!.DangerousRelease();
            }

            if (ref1)
            {
                event1!.DangerousRelease();
            }

            if (ref0)
            {
                event0.DangerousRelease();
            }
        }
    }
}

public sealed class HvSocketListener : IDisposable
{
    private readonly SafeSocketHandle _listenSocket;
    private readonly SafeWsaEventHandle _acceptEvent;
    private readonly SafeWsaEventHandle _disposeWakeEvent;
    private readonly bool _rejectLoopbackPeers;
    private int _disposed;

    public unsafe HvSocketListener(
        Guid vmId,
        Guid serviceId,
        int backlog = 64,
        bool rejectLoopbackPeers = false)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(backlog);

        VmId = vmId;
        ServiceId = serviceId;
        _rejectLoopbackPeers = rejectLoopbackPeers;

        SafeSocketHandle socket = HvSocket.CreateRawHvSocket();
        SafeWsaEventHandle? acceptEvent = null;
        SafeWsaEventHandle? disposeWakeEvent = null;
        try
        {
            var address = new SOCKADDR_HV
            {
                Family = HvSocket.AF_HYPERV,
                Reserved = 0,
                VmId = vmId,
                ServiceId = serviceId,
            };

            int bindResult = Winsock2.Bind(socket, &address, Unsafe.SizeOf<SOCKADDR_HV>());
            if (bindResult == Winsock2.SocketError)
            {
                int error = Marshal.GetLastPInvokeError();
                throw new SocketException(error);
            }

            int listenResult = Winsock2.Listen(socket, backlog);
            if (listenResult == Winsock2.SocketError)
            {
                int error = Marshal.GetLastPInvokeError();
                throw new SocketException(error);
            }

            acceptEvent = HvSocket.CreateWsaEvent();
            disposeWakeEvent = HvSocket.CreateWsaEvent();
            HvSocket.BindNetworkEvents(socket, acceptEvent, Winsock2.FdAccept | Winsock2.FdClose);

            _listenSocket = socket;
            _acceptEvent = acceptEvent;
            _disposeWakeEvent = disposeWakeEvent;
        }
        catch
        {
            socket.Dispose();
            acceptEvent?.Dispose();
            disposeWakeEvent?.Dispose();
            throw;
        }
    }

    public Guid VmId { get; }

    public Guid ServiceId { get; }

    public Task<HvSocketStream> AcceptAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();

        if (TryAcceptOnce(out HvSocketStream? accepted))
        {
            return Task.FromResult(accepted);
        }

        // Long-lived HvSocket listener accept waits use a dedicated event-driven thread
        // sleeping in WSAWaitForMultipleEvents so they never starve the .NET ThreadPool
        // and incur zero idle CPU wakeups.
        return Task.Factory.StartNew(
            () => AcceptCore(cancellationToken),
            cancellationToken,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _disposeWakeEvent.TrySet();
        _listenSocket.Dispose();
        _acceptEvent.Dispose();
        _disposeWakeEvent.Dispose();
    }

    private HvSocketStream AcceptCore(CancellationToken cancellationToken)
    {
        using SafeWsaEventHandle? cancelEvent = cancellationToken.CanBeCanceled
            ? HvSocket.CreateWsaEvent()
            : null;
        using CancellationTokenRegistration cancelRegistration = cancelEvent is not null
            ? cancellationToken.Register(static state => ((SafeWsaEventHandle)state!).TrySet(), cancelEvent)
            : default;

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (TryAcceptOnce(out HvSocketStream? accepted))
            {
                return accepted;
            }

            uint waitResult = HvSocket.WaitForEvents(
                _acceptEvent,
                _disposeWakeEvent,
                cancelEvent,
                event3: null,
                Winsock2.SafetyWaitTimeoutMs);

            cancellationToken.ThrowIfCancellationRequested();
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (waitResult == Winsock2.WsaWaitFailed)
            {
                int error = Marshal.GetLastPInvokeError();
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                throw new SocketException(error);
            }

            if (waitResult == Winsock2.WsaWaitEvent0)
            {
                int enumResult = Winsock2.WsaEnumNetworkEvents(_listenSocket, _acceptEvent, out Winsock2.WsaNetworkEvents netEvents);
                if (enumResult == Winsock2.SocketError)
                {
                    int error = Marshal.GetLastPInvokeError();
                    ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                    throw new SocketException(error);
                }

                if ((netEvents.NetworkEvents & Winsock2.FdAccept) != 0)
                {
                    int acceptError = netEvents.ErrorCode[Winsock2.FdAcceptBit];
                    if (acceptError != 0)
                    {
                        throw new SocketException(acceptError);
                    }
                }

                if ((netEvents.NetworkEvents & Winsock2.FdClose) != 0)
                {
                    int closeError = netEvents.ErrorCode[Winsock2.FdCloseBit];
                    ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                    throw new SocketException(closeError != 0 ? closeError : Winsock2.WsaConnAborted);
                }
            }
        }
    }

    private unsafe bool TryAcceptOnce(out HvSocketStream acceptedStream)
    {
        while (true)
        {
            SOCKADDR_HV remoteAddress = default;
            int addressLength = Unsafe.SizeOf<SOCKADDR_HV>();

            nint acceptedRaw = Winsock2.Accept(_listenSocket, &remoteAddress, &addressLength);
            if (acceptedRaw != Winsock2.InvalidSocket)
            {
                var acceptedHandle = new SafeSocketHandle(acceptedRaw, ownsHandle: true);
                if (_rejectLoopbackPeers && remoteAddress.VmId == HvSocket.HvGuidLoopback)
                {
                    acceptedHandle.Dispose();
                    continue;
                }

                try
                {
                    // Rebind the accepted socket onto its own dedicated WSAEventSelect event object.
                    acceptedStream = new HvSocketStream(acceptedHandle, remoteAddress.VmId, remoteAddress.ServiceId);
                    return true;
                }
                catch
                {
                    acceptedHandle.Dispose();
                    throw;
                }
            }

            int error = Marshal.GetLastPInvokeError();
            if (error == Winsock2.WsaIntr)
            {
                continue;
            }

            if (error == Winsock2.WsaWouldBlock)
            {
                acceptedStream = null!;
                return false;
            }

            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            throw new SocketException(error);
        }
    }
}

public static class HvSocketClient
{
    public static Task<HvSocketStream> ConnectAsync(
        Guid vmId,
        Guid serviceId,
        CancellationToken cancellationToken = default)
    {
        return ConnectCoreAsync(vmId, serviceId, connectTimeout: null, cancellationToken);
    }

    public static Task<HvSocketStream> ConnectAsync(
        Guid vmId,
        Guid serviceId,
        TimeSpan connectTimeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(connectTimeout, TimeSpan.Zero);
        return ConnectCoreAsync(vmId, serviceId, connectTimeout, cancellationToken);
    }

    private static async Task<HvSocketStream> ConnectCoreAsync(
        Guid vmId,
        Guid serviceId,
        TimeSpan? connectTimeout,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (connectTimeout is null)
        {
            return await Task.Run(
                () => ConnectEventDriven(vmId, serviceId, connectTimeoutMs: null, cancellationToken),
                cancellationToken).ConfigureAwait(false);
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(connectTimeout.Value);

        uint timeoutMs = (uint)Math.Clamp(
            (long)connectTimeout.Value.TotalMilliseconds,
            1L,
            HvSocket.HVSOCKET_CONNECT_TIMEOUT_MAX);

        try
        {
            return await Task.Run(
                () => ConnectEventDriven(vmId, serviceId, timeoutMs, timeoutCts.Token),
                timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"Timed out connecting HvSocket to VM '{vmId}' service '{serviceId}' after {connectTimeout.Value}.");
        }
    }

    private static unsafe HvSocketStream ConnectEventDriven(
        Guid vmId,
        Guid serviceId,
        uint? connectTimeoutMs,
        CancellationToken cancellationToken)
    {
        SafeSocketHandle socket = HvSocket.CreateRawHvSocket();
        using SafeWsaEventHandle connectEvent = HvSocket.CreateWsaEvent();
        using SafeWsaEventHandle? cancelEvent = cancellationToken.CanBeCanceled
            ? HvSocket.CreateWsaEvent()
            : null;
        using CancellationTokenRegistration cancelRegistration = cancelEvent is not null
            ? cancellationToken.Register(static state => ((SafeWsaEventHandle)state!).TrySet(), cancelEvent)
            : default;

        try
        {
            if (connectTimeoutMs is uint timeoutMs)
            {
                int optResult = Winsock2.SetSockOpt(
                    socket,
                    HvSocket.HV_PROTOCOL_RAW,
                    HvSocket.HVSOCKET_CONNECT_TIMEOUT,
                    &timeoutMs,
                    sizeof(uint));

                if (optResult == Winsock2.SocketError)
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new SocketException(error);
                }
            }

            // WSAEventSelect automatically switches the socket to non-blocking mode.
            HvSocket.BindNetworkEvents(socket, connectEvent, Winsock2.FdConnect | Winsock2.FdClose);

            var address = new SOCKADDR_HV
            {
                Family = HvSocket.AF_HYPERV,
                Reserved = 0,
                VmId = vmId,
                ServiceId = serviceId,
            };

            int connectResult = Winsock2.Connect(socket, &address, Unsafe.SizeOf<SOCKADDR_HV>());
            if (connectResult == Winsock2.SocketError)
            {
                int error = Marshal.GetLastPInvokeError();
                if (error != Winsock2.WsaWouldBlock && error != Winsock2.WsaInProgress)
                {
                    throw new SocketException(error);
                }

                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    uint waitResult = HvSocket.WaitForEvents(
                        connectEvent,
                        cancelEvent,
                        event2: null,
                        event3: null,
                        Winsock2.SafetyWaitTimeoutMs);

                    cancellationToken.ThrowIfCancellationRequested();

                    if (waitResult == Winsock2.WsaWaitFailed)
                    {
                        int waitError = Marshal.GetLastPInvokeError();
                        throw new SocketException(waitError);
                    }

                    if (waitResult == Winsock2.WsaWaitEvent0)
                    {
                        int enumResult = Winsock2.WsaEnumNetworkEvents(socket, connectEvent, out Winsock2.WsaNetworkEvents netEvents);
                        if (enumResult == Winsock2.SocketError)
                        {
                            int enumError = Marshal.GetLastPInvokeError();
                            throw new SocketException(enumError);
                        }

                        if ((netEvents.NetworkEvents & Winsock2.FdConnect) != 0)
                        {
                            int connectError = netEvents.ErrorCode[Winsock2.FdConnectBit];
                            if (connectError != 0)
                            {
                                throw new SocketException(connectError);
                            }

                            break;
                        }

                        if ((netEvents.NetworkEvents & Winsock2.FdClose) != 0)
                        {
                            int closeError = netEvents.ErrorCode[Winsock2.FdCloseBit];
                            throw new SocketException(closeError != 0 ? closeError : Winsock2.WsaConnRefused);
                        }
                    }
                    else if (waitResult == Winsock2.WsaWaitTimeout)
                    {
                        // AF_HYPERV can occasionally drop edge-triggered FD_CONNECT notifications;
                        // probe non-blocking select(0) so connect never stalls indefinitely.
                        if (TryProbeNonBlockingConnect(socket, out int probeError))
                        {
                            if (probeError != 0)
                            {
                                throw new SocketException(probeError);
                            }

                            break;
                        }
                    }
                }
            }

            // Constructing HvSocketStream rebinds the socket away from connectEvent before connectEvent disposes.
            return new HvSocketStream(socket, vmId, serviceId);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static unsafe bool TryProbeNonBlockingConnect(SafeSocketHandle socket, out int connectError)
    {
        connectError = 0;
        bool refAdded = false;
        try
        {
            socket.DangerousAddRef(ref refAdded);
            nint rawSocket = socket.DangerousGetHandle();

            var writeSet = new Winsock2.FdSetSingle { Count = 1, Socket0 = rawSocket };
            var exceptSet = new Winsock2.FdSetSingle { Count = 1, Socket0 = rawSocket };
            var zeroTimeout = new Winsock2.TimeVal { Seconds = 0, Microseconds = 0 };

            int ready = Winsock2.Select(0, null, &writeSet, &exceptSet, &zeroTimeout);
            if (ready <= 0)
            {
                return false;
            }

            int socketError = 0;
            int optionLen = sizeof(int);
            if (Winsock2.GetSockOpt(socket, Winsock2.SolSocket, Winsock2.SoError, &socketError, &optionLen) == 0
                && socketError != 0)
            {
                connectError = socketError;
                return true;
            }

            if (exceptSet.Count > 0)
            {
                connectError = Winsock2.WsaConnRefused;
                return true;
            }

            return writeSet.Count > 0;
        }
        finally
        {
            if (refAdded)
            {
                socket.DangerousRelease();
            }
        }
    }
}

public sealed class HvSocketStream : Stream
{
    private readonly SafeSocketHandle _socket;
    private readonly SafeWsaEventHandle _socketEvent;
    private readonly SafeWsaEventHandle _readReadyEvent;
    private readonly SafeWsaEventHandle _writeReadyEvent;
    private readonly SafeWsaEventHandle _disposeWakeEvent;
    private readonly Lock _eventLock = new();

    private bool _peerCloseObserved;
    private int _peerCloseError;
    private int _readError;
    private int _writeError;
    private int _disposed;

    public HvSocketStream(SafeSocketHandle socket, Guid remoteVmId, Guid remoteServiceId)
    {
        ArgumentNullException.ThrowIfNull(socket);
        if (socket.IsInvalid)
        {
            throw new ArgumentException("Socket handle is invalid.", nameof(socket));
        }

        SafeWsaEventHandle? socketEvent = null;
        SafeWsaEventHandle? readReadyEvent = null;
        SafeWsaEventHandle? writeReadyEvent = null;
        SafeWsaEventHandle? disposeWakeEvent = null;
        try
        {
            socketEvent = HvSocket.CreateWsaEvent();
            readReadyEvent = HvSocket.CreateWsaEvent();
            writeReadyEvent = HvSocket.CreateWsaEvent();
            disposeWakeEvent = HvSocket.CreateWsaEvent();

            HvSocket.BindNetworkEvents(
                socket,
                socketEvent,
                Winsock2.FdRead | Winsock2.FdWrite | Winsock2.FdClose);

            _socket = socket;
            _socketEvent = socketEvent;
            _readReadyEvent = readReadyEvent;
            _writeReadyEvent = writeReadyEvent;
            _disposeWakeEvent = disposeWakeEvent;
            RemoteVmId = remoteVmId;
            RemoteServiceId = remoteServiceId;
        }
        catch
        {
            socketEvent?.Dispose();
            readReadyEvent?.Dispose();
            writeReadyEvent?.Dispose();
            disposeWakeEvent?.Dispose();
            throw;
        }
    }

    public Guid RemoteVmId { get; }

    public Guid RemoteServiceId { get; }

    public override bool CanRead => Volatile.Read(ref _disposed) == 0;

    public override bool CanSeek => false;

    public override bool CanWrite => Volatile.Read(ref _disposed) == 0;

    public override long Length => throw new NotSupportedException("HvSocketStream does not support seeking.");

    public override long Position
    {
        get => throw new NotSupportedException("HvSocketStream does not support seeking.");
        set => throw new NotSupportedException("HvSocketStream does not support seeking.");
    }

    public void ShutdownSend()
    {
        if (Volatile.Read(ref _disposed) != 0 || _socket.IsClosed || _socket.IsInvalid)
        {
            return;
        }

        _ = Winsock2.Shutdown(_socket, Winsock2.SdSend);
    }

    public override void Flush()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.CompletedTask;
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (buffer.IsEmpty)
        {
            return 0;
        }

        return ReadBlocking(buffer, CancellationToken.None);
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<int>(cancellationToken);
        }

        if (buffer.IsEmpty)
        {
            return ValueTask.FromResult(0);
        }

        if (TryReceiveOnce(buffer.Span, out int bytesRead))
        {
            return ValueTask.FromResult(bytesRead);
        }

        return new ValueTask<int>(Task.Run(() => ReadBlocking(buffer.Span, cancellationToken), cancellationToken));
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        Write(buffer.AsSpan(offset, count));
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (buffer.IsEmpty)
        {
            return;
        }

        WriteBlocking(buffer, CancellationToken.None);
    }

    public override Task WriteAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled(cancellationToken);
        }

        if (buffer.IsEmpty)
        {
            return ValueTask.CompletedTask;
        }

        int totalSent = 0;
        while (totalSent < buffer.Length)
        {
            if (!TrySendOnce(buffer.Span[totalSent..], out int sentNow))
            {
                ReadOnlyMemory<byte> remaining = buffer[totalSent..];
                return new ValueTask(Task.Run(() => WriteBlocking(remaining.Span, cancellationToken), cancellationToken));
            }

            totalSent += sentNow;
        }

        return ValueTask.CompletedTask;
    }

    public override long Seek(long offset, SeekOrigin origin)
    {
        throw new NotSupportedException("HvSocketStream does not support seeking.");
    }

    public override void SetLength(long value)
    {
        throw new NotSupportedException("HvSocketStream does not support setting length.");
    }

    protected override void Dispose(bool disposing)
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && disposing)
        {
            _disposeWakeEvent.TrySet();

            if (!_socket.IsClosed && !_socket.IsInvalid)
            {
                _ = Winsock2.Shutdown(_socket, Winsock2.SdBoth);
            }

            _socket.Dispose();
            _socketEvent.Dispose();
            _readReadyEvent.Dispose();
            _writeReadyEvent.Dispose();
            _disposeWakeEvent.Dispose();
        }

        base.Dispose(disposing);
    }

    private int ReadBlocking(Span<byte> buffer, CancellationToken cancellationToken)
    {
        using SafeWsaEventHandle? cancelEvent = cancellationToken.CanBeCanceled
            ? HvSocket.CreateWsaEvent()
            : null;
        using CancellationTokenRegistration cancelRegistration = cancelEvent is not null
            ? cancellationToken.Register(static state => ((SafeWsaEventHandle)state!).TrySet(), cancelEvent)
            : default;

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            _readReadyEvent.TryReset();

            if (TryReceiveOnce(buffer, out int bytesRead))
            {
                return bytesRead;
            }

            int readError;
            bool peerClosed;
            int closeError;
            lock (_eventLock)
            {
                readError = _readError;
                _readError = 0;
                peerClosed = _peerCloseObserved;
                closeError = _peerCloseError;
            }

            if (readError != 0)
            {
                throw new IOException(
                    $"HvSocket receive failed with Winsock error {readError}.",
                    new SocketException(readError));
            }

            if (peerClosed)
            {
                if (TryReceiveOnce(buffer, out int trailingBytes))
                {
                    return trailingBytes;
                }

                if (closeError != 0)
                {
                    throw new IOException(
                        $"HvSocket receive failed with Winsock error {closeError}.",
                        new SocketException(closeError));
                }

                return 0;
            }

            WaitForNetworkActivity(_readReadyEvent, cancelEvent, cancellationToken);
        }
    }

    private void WriteBlocking(ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
    {
        using SafeWsaEventHandle? cancelEvent = cancellationToken.CanBeCanceled
            ? HvSocket.CreateWsaEvent()
            : null;
        using CancellationTokenRegistration cancelRegistration = cancelEvent is not null
            ? cancellationToken.Register(static state => ((SafeWsaEventHandle)state!).TrySet(), cancelEvent)
            : default;

        int totalSent = 0;
        while (totalSent < buffer.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            _writeReadyEvent.TryReset();

            if (TrySendOnce(buffer[totalSent..], out int sentNow))
            {
                totalSent += sentNow;
                continue;
            }

            int writeError;
            int abortiveCloseError;
            lock (_eventLock)
            {
                writeError = _writeError;
                _writeError = 0;
                abortiveCloseError = _peerCloseObserved && _peerCloseError != 0 ? _peerCloseError : 0;
            }

            if (writeError != 0)
            {
                throw new IOException(
                    $"HvSocket send failed with Winsock error {writeError}.",
                    new SocketException(writeError));
            }

            if (abortiveCloseError != 0)
            {
                throw new IOException(
                    $"HvSocket send failed with Winsock error {abortiveCloseError}.",
                    new SocketException(abortiveCloseError));
            }

            WaitForNetworkActivity(_writeReadyEvent, cancelEvent, cancellationToken);
        }
    }

    private void WaitForNetworkActivity(
        SafeWsaEventHandle directionReadyEvent,
        SafeWsaEventHandle? cancelEvent,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        uint waitResult = HvSocket.WaitForEvents(
            _socketEvent,
            directionReadyEvent,
            _disposeWakeEvent,
            cancelEvent,
            Winsock2.SafetyWaitTimeoutMs);

        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (waitResult == Winsock2.WsaWaitFailed)
        {
            int error = Marshal.GetLastPInvokeError();
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            throw new IOException(
                $"HvSocket event wait failed with Winsock error {error}.",
                new SocketException(error));
        }

        if (waitResult == Winsock2.WsaWaitEvent0)
        {
            DrainSocketEvents();
        }
    }

    private void DrainSocketEvents()
    {
        lock (_eventLock)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            int enumResult = Winsock2.WsaEnumNetworkEvents(
                _socket,
                _socketEvent,
                out Winsock2.WsaNetworkEvents netEvents);

            if (enumResult == Winsock2.SocketError)
            {
                int error = Marshal.GetLastPInvokeError();
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                throw new IOException(
                    $"WSAEnumNetworkEvents failed with Winsock error {error}.",
                    new SocketException(error));
            }

            int occurred = netEvents.NetworkEvents;
            if ((occurred & Winsock2.FdRead) != 0)
            {
                int readError = netEvents.ErrorCode[Winsock2.FdReadBit];
                if (readError != 0)
                {
                    _readError = readError;
                }

                _readReadyEvent.TrySet();
            }

            if ((occurred & Winsock2.FdWrite) != 0)
            {
                int writeError = netEvents.ErrorCode[Winsock2.FdWriteBit];
                if (writeError != 0)
                {
                    _writeError = writeError;
                }

                _writeReadyEvent.TrySet();
            }

            if ((occurred & Winsock2.FdClose) != 0)
            {
                _peerCloseObserved = true;
                int closeError = netEvents.ErrorCode[Winsock2.FdCloseBit];
                if (closeError != 0)
                {
                    _peerCloseError = closeError;
                }

                _readReadyEvent.TrySet();
                _writeReadyEvent.TrySet();
            }
        }
    }

    private unsafe bool TryReceiveOnce(Span<byte> buffer, out int bytesRead)
    {
        fixed (byte* bufferPtr = buffer)
        {
            while (true)
            {
                int received = Winsock2.Recv(_socket, bufferPtr, buffer.Length, 0);
                if (received >= 0)
                {
                    bytesRead = received;
                    return true;
                }

                int error = Marshal.GetLastPInvokeError();
                if (error == Winsock2.WsaIntr)
                {
                    continue;
                }

                if (error == Winsock2.WsaWouldBlock)
                {
                    bytesRead = 0;
                    return false;
                }

                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                throw new IOException(
                    $"HvSocket receive failed with Winsock error {error}.",
                    new SocketException(error));
            }
        }
    }

    private unsafe bool TrySendOnce(ReadOnlySpan<byte> buffer, out int bytesWritten)
    {
        fixed (byte* bufferPtr = buffer)
        {
            while (true)
            {
                int sent = Winsock2.Send(_socket, bufferPtr, buffer.Length, 0);
                if (sent > 0)
                {
                    bytesWritten = sent;
                    return true;
                }

                if (sent == 0)
                {
                    throw new IOException("HvSocket connection closed during write.");
                }

                int error = Marshal.GetLastPInvokeError();
                if (error == Winsock2.WsaIntr)
                {
                    continue;
                }

                if (error == Winsock2.WsaWouldBlock)
                {
                    bytesWritten = 0;
                    return false;
                }

                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                throw new IOException(
                    $"HvSocket send failed with Winsock error {error}.",
                    new SocketException(error));
            }
        }
    }
}

internal static unsafe partial class Winsock2
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct WsaNetworkEvents
    {
        public int NetworkEvents;
        public ErrorCodeArray ErrorCode;

        [InlineArray(FdMaxEvents)]
        internal struct ErrorCodeArray
        {
            private int _element0;
        }
    }

    internal const nint InvalidSocket = -1;
    internal const int SocketError = -1;
    internal const int SdSend = 1;
    internal const int SdBoth = 2;

    internal const int FdReadBit = 0;
    internal const int FdWriteBit = 1;
    internal const int FdAcceptBit = 3;
    internal const int FdConnectBit = 4;
    internal const int FdCloseBit = 5;
    internal const int FdMaxEvents = 10;

    internal const int FdRead = 1 << FdReadBit;
    internal const int FdWrite = 1 << FdWriteBit;
    internal const int FdAccept = 1 << FdAcceptBit;
    internal const int FdConnect = 1 << FdConnectBit;
    internal const int FdClose = 1 << FdCloseBit;

    [StructLayout(LayoutKind.Sequential)]
    internal struct FdSetSingle
    {
        public uint Count;
        public nint Socket0;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TimeVal
    {
        public int Seconds;
        public int Microseconds;
    }

    internal const int SolSocket = 0xFFFF;
    internal const int SoError = 0x1007;

    internal const uint WsaWaitEvent0 = 0u;
    internal const uint WsaWaitTimeout = 0x00000102u;
    internal const uint WsaWaitFailed = 0xFFFFFFFFu;
    internal const uint WsaInfinite = 0xFFFFFFFFu;
    internal const uint SafetyWaitTimeoutMs = 250u;

    internal const int WsaIntr = 10004;
    internal const int WsaWouldBlock = 10035;
    internal const int WsaInProgress = 10036;
    internal const int WsaConnAborted = 10053;
    internal const int WsaConnRefused = 10061;

    [LibraryImport("ws2_32.dll", EntryPoint = "WSAStartup")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int WsaStartup(ushort versionRequested, byte* wsaData);

    [LibraryImport("ws2_32.dll", EntryPoint = "socket", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint Socket(int addressFamily, int socketType, int protocol);

    [LibraryImport("ws2_32.dll", EntryPoint = "bind", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int Bind(SafeSocketHandle socket, SOCKADDR_HV* name, int nameLength);

    [LibraryImport("ws2_32.dll", EntryPoint = "listen", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int Listen(SafeSocketHandle socket, int backlog);

    [LibraryImport("ws2_32.dll", EntryPoint = "accept", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint Accept(SafeSocketHandle socket, SOCKADDR_HV* address, int* addressLength);

    [LibraryImport("ws2_32.dll", EntryPoint = "connect", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int Connect(SafeSocketHandle socket, SOCKADDR_HV* name, int nameLength);

    [LibraryImport("ws2_32.dll", EntryPoint = "send", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int Send(SafeSocketHandle socket, byte* buffer, int length, int flags);

    [LibraryImport("ws2_32.dll", EntryPoint = "recv", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int Recv(SafeSocketHandle socket, byte* buffer, int length, int flags);

    [LibraryImport("ws2_32.dll", EntryPoint = "shutdown", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int Shutdown(SafeSocketHandle socket, int how);

    [LibraryImport("ws2_32.dll", EntryPoint = "closesocket", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int CloseSocket(nint socket);

    [LibraryImport("ws2_32.dll", EntryPoint = "setsockopt", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int SetSockOpt(
        SafeSocketHandle socket,
        int level,
        int optionName,
        uint* optionValue,
        int optionLength);

    [LibraryImport("ws2_32.dll", EntryPoint = "getsockopt", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetSockOpt(
        SafeSocketHandle socket,
        int level,
        int optionName,
        int* optionValue,
        int* optionLength);

    [LibraryImport("ws2_32.dll", EntryPoint = "select", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int Select(
        int nfds,
        FdSetSingle* readFds,
        FdSetSingle* writeFds,
        FdSetSingle* exceptFds,
        TimeVal* timeout);

    [LibraryImport("ws2_32.dll", EntryPoint = "WSACreateEvent", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint WsaCreateEvent();

    [LibraryImport("ws2_32.dll", EntryPoint = "WSACloseEvent", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool WsaCloseEvent(nint eventHandle);

    [LibraryImport("ws2_32.dll", EntryPoint = "WSASetEvent", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool WsaSetEvent(nint eventHandle);

    [LibraryImport("ws2_32.dll", EntryPoint = "WSAResetEvent", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool WsaResetEvent(nint eventHandle);

    [LibraryImport("ws2_32.dll", EntryPoint = "WSAEventSelect", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int WsaEventSelect(
        SafeSocketHandle socket,
        SafeWsaEventHandle eventObject,
        int networkEvents);

    [LibraryImport("ws2_32.dll", EntryPoint = "WSAEnumNetworkEvents", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int WsaEnumNetworkEvents(
        SafeSocketHandle socket,
        SafeWsaEventHandle eventObject,
        out WsaNetworkEvents networkEvents);

    [LibraryImport("ws2_32.dll", EntryPoint = "WSAWaitForMultipleEvents", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint WsaWaitForMultipleEvents(
        uint eventCount,
        nint* events,
        [MarshalAs(UnmanagedType.Bool)] bool waitAll,
        uint timeoutMilliseconds,
        [MarshalAs(UnmanagedType.Bool)] bool alertable);
}
