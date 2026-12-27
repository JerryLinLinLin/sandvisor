using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Native AOT-safe Windows Service Control Manager (SCM) <see cref="IHostLifetime"/> implementation
/// that subscribes to <c>SERVICE_ACCEPT_PRESHUTDOWN</c> and <c>SERVICE_ACCEPT_SHUTDOWN</c> so the
/// guest agent can flush its advisory OS-shutdown hint over HvSocket before Windows tears down
/// networking and hypervisor sockets.
/// </summary>
internal sealed partial class GuestWindowsServiceLifetime : IHostLifetime, IDisposable
{
    private const uint ServiceWin32OwnProcess = 0x00000010u;

    private const uint ServiceStopped = 0x00000001u;
    private const uint ServiceStartPending = 0x00000002u;
    private const uint ServiceStopPending = 0x00000003u;
    private const uint ServiceRunning = 0x00000004u;

    private const uint ServiceAcceptStop = 0x00000001u;
    private const uint ServiceAcceptShutdown = 0x00000004u;
    private const uint ServiceAcceptPreShutdown = 0x00000100u;

    private const uint ServiceControlStop = 0x00000001u;
    private const uint ServiceControlInterrogate = 0x00000004u;
    private const uint ServiceControlShutdown = 0x00000005u;
    private const uint ServiceControlPreShutdown = 0x0000000Fu;

    private const uint NoError = 0u;
    private const uint ErrorCallNotImplemented = 120u;
    private const uint ErrorExceptionInService = 1064u;

    private const uint DefaultWaitHintMs = 15_000u;

    private static GuestWindowsServiceLifetime? s_activeInstance;

    private readonly string _serviceName;
    private readonly IHostApplicationLifetime _applicationLifetime;
    private readonly Func<CancellationToken, Task> _onOsShutdownAsync;
    private readonly ILogger<GuestWindowsServiceLifetime> _logger;
    private readonly Lock _statusLock = new();
    private readonly TaskCompletionSource _delayStart = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly ManualResetEventSlim _serviceStopCompleteEvent = new(initialState: false);

    private CancellationTokenRegistration _startedRegistration;
    private CancellationTokenRegistration _stoppingRegistration;
    private CancellationTokenRegistration _stoppedRegistration;
    private Thread? _dispatcherThread;
    private nint _statusHandle;
    private GuestSystemNative.ServiceStatus _currentStatus;
    private uint _checkPoint;
    private int _startedSuccessfully;
    private int _osShutdownHandled;
    private int _stoppedReported;
    private int _disposed;

    public GuestWindowsServiceLifetime(
        string serviceName,
        IHostApplicationLifetime applicationLifetime,
        Func<CancellationToken, Task> onOsShutdownAsync,
        ILogger<GuestWindowsServiceLifetime> logger)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        ArgumentNullException.ThrowIfNull(applicationLifetime);
        ArgumentNullException.ThrowIfNull(onOsShutdownAsync);
        ArgumentNullException.ThrowIfNull(logger);

        _serviceName = serviceName.Trim();
        _applicationLifetime = applicationLifetime;
        _onOsShutdownAsync = onOsShutdownAsync;
        _logger = logger;
        _currentStatus = new GuestSystemNative.ServiceStatus
        {
            ServiceType = ServiceWin32OwnProcess,
            CurrentState = ServiceStartPending,
            ControlsAccepted = 0u,
            Win32ExitCode = NoError,
            ServiceSpecificExitCode = 0u,
            CheckPoint = 0u,
            WaitHint = DefaultWaitHintMs,
        };
    }

    public Task WaitForStartAsync(CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled(cancellationToken);
        }

        if (Interlocked.CompareExchange(ref s_activeInstance, this, null) is not null)
        {
            throw new InvalidOperationException("Only one GuestWindowsServiceLifetime instance can run per process.");
        }

        _startedRegistration = _applicationLifetime.ApplicationStarted.Register(OnApplicationStarted);
        _stoppingRegistration = _applicationLifetime.ApplicationStopping.Register(OnApplicationStopping);
        _stoppedRegistration = _applicationLifetime.ApplicationStopped.Register(OnApplicationStopped);

        _dispatcherThread = new Thread(RunServiceDispatcher)
        {
            IsBackground = false,
            Name = "GuestScmDispatcher",
        };
        _dispatcherThread.Start();

        return _delayStart.Task.WaitAsync(cancellationToken);
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        ReportServiceStopped(win32ExitCode: NoError);
        return Task.CompletedTask;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _startedRegistration.Dispose();
        _stoppingRegistration.Dispose();
        _stoppedRegistration.Dispose();

        // If host startup threw before ApplicationStarted/StopAsync ran, report SERVICE_STOPPED
        // with a non-zero Win32 exit code so SCM does not hang waiting for SERVICE_START_PENDING.
        uint exitCode = Volatile.Read(ref _startedSuccessfully) != 0 ? NoError : ErrorExceptionInService;
        ReportServiceStopped(exitCode);

        Thread? dispatcherThread = _dispatcherThread;
        if (dispatcherThread is not null
            && dispatcherThread.IsAlive
            && dispatcherThread != Thread.CurrentThread)
        {
            _ = dispatcherThread.Join(TimeSpan.FromSeconds(5));
        }

        _ = Interlocked.CompareExchange(ref s_activeInstance, null, this);
        _serviceStopCompleteEvent.Dispose();
    }

    private unsafe void RunServiceDispatcher()
    {
        try
        {
            fixed (char* serviceNamePtr = _serviceName)
            {
                ServiceTableEntryW* serviceTable = stackalloc ServiceTableEntryW[2];
                serviceTable[0] = new ServiceTableEntryW
                {
                    ServiceName = serviceNamePtr,
                    ServiceProc = &ServiceMain,
                };
                serviceTable[1] = default;

                if (!StartServiceCtrlDispatcherW(serviceTable))
                {
                    int error = Marshal.GetLastPInvokeError();
                    _delayStart.TrySetException(new Win32Exception(
                        error,
                        $"StartServiceCtrlDispatcherW failed for service '{_serviceName}' (Win32 error {error})."));
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _delayStart.TrySetException(ex);
        }
        finally
        {
            _ = Interlocked.CompareExchange(ref s_activeInstance, null, this);
        }
    }

    private unsafe void OnServiceMain()
    {
        nint statusHandle = RegisterServiceCtrlHandlerExW(
            _serviceName,
            &ServiceControlHandlerEx,
            context: nint.Zero);
        if (statusHandle == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            _delayStart.TrySetException(new Win32Exception(
                error,
                $"RegisterServiceCtrlHandlerExW failed for service '{_serviceName}' (Win32 error {error})."));
            return;
        }

        Volatile.Write(ref _statusHandle, statusHandle);
        UpdateStatus(ServiceStartPending, controlsAccepted: 0u, win32ExitCode: NoError, waitHintMs: DefaultWaitHintMs);

        _ = _delayStart.TrySetResult();

        // Keep ServiceMain alive until Host shutdown completes and SERVICE_STOPPED is reported.
        _serviceStopCompleteEvent.Wait();
    }

    private uint OnControlCode(uint controlCode)
    {
        switch (controlCode)
        {
            case ServiceControlInterrogate:
                ReReportCurrentStatus();
                return NoError;

            case ServiceControlStop:
                UpdateStatus(ServiceStopPending, controlsAccepted: 0u, win32ExitCode: NoError, waitHintMs: DefaultWaitHintMs);
                _ = ThreadPool.UnsafeQueueUserWorkItem(
                    static state => state._applicationLifetime.StopApplication(),
                    this,
                    preferLocal: false);
                return NoError;

            case ServiceControlPreShutdown:
            case ServiceControlShutdown:
                if (Interlocked.Exchange(ref _osShutdownHandled, 1) == 0)
                {
                    UpdateStatus(
                        ServiceStopPending,
                        controlsAccepted: 0u,
                        win32ExitCode: NoError,
                        waitHintMs: DefaultWaitHintMs);
                    _ = Task.Run(() => HandleOsShutdownAsync(controlCode), CancellationToken.None);
                }

                return NoError;

            default:
                return ErrorCallNotImplemented;
        }
    }

    private async Task HandleOsShutdownAsync(uint controlCode)
    {
        try
        {
            GuestWindowsServiceLifetimeLog.OsShutdownControlReceived(_logger, controlCode);
            await _onOsShutdownAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            GuestWindowsServiceLifetimeLog.OsShutdownDrainFailed(_logger, ex);
        }
        finally
        {
            _applicationLifetime.StopApplication();
        }
    }

    private void OnApplicationStarted()
    {
        Volatile.Write(ref _startedSuccessfully, 1);
        UpdateStatus(
            ServiceRunning,
            controlsAccepted: ServiceAcceptStop | ServiceAcceptShutdown | ServiceAcceptPreShutdown,
            win32ExitCode: NoError,
            waitHintMs: 0u);
    }

    private void OnApplicationStopping()
    {
        UpdateStatus(ServiceStopPending, controlsAccepted: 0u, win32ExitCode: NoError, waitHintMs: DefaultWaitHintMs);
    }

    private void OnApplicationStopped()
    {
        ReportServiceStopped(win32ExitCode: NoError);
    }

    private void ReportServiceStopped(uint win32ExitCode)
    {
        if (Interlocked.Exchange(ref _stoppedReported, 1) == 0)
        {
            UpdateStatus(ServiceStopped, controlsAccepted: 0u, win32ExitCode: win32ExitCode, waitHintMs: 0u);
        }

        try
        {
            _serviceStopCompleteEvent.Set();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void UpdateStatus(uint state, uint controlsAccepted, uint win32ExitCode, uint waitHintMs)
    {
        lock (_statusLock)
        {
            nint handle = Volatile.Read(ref _statusHandle);
            if (handle == nint.Zero)
            {
                return;
            }

            bool isPending = state is ServiceStartPending or ServiceStopPending;
            uint checkPoint = isPending ? ++_checkPoint : 0u;
            _currentStatus = new GuestSystemNative.ServiceStatus
            {
                ServiceType = ServiceWin32OwnProcess,
                CurrentState = state,
                ControlsAccepted = controlsAccepted,
                Win32ExitCode = win32ExitCode,
                ServiceSpecificExitCode = 0u,
                CheckPoint = checkPoint,
                WaitHint = waitHintMs,
            };

            _ = SetServiceStatus(handle, ref _currentStatus);
        }
    }

    private void ReReportCurrentStatus()
    {
        lock (_statusLock)
        {
            nint handle = Volatile.Read(ref _statusHandle);
            if (handle == nint.Zero)
            {
                return;
            }

            _ = SetServiceStatus(handle, ref _currentStatus);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void ServiceMain(uint argc, char** argv)
    {
        s_activeInstance?.OnServiceMain();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static uint ServiceControlHandlerEx(
        uint controlCode,
        uint eventType,
        nint eventData,
        nint context)
    {
        GuestWindowsServiceLifetime? instance = s_activeInstance;
        return instance is not null
            ? instance.OnControlCode(controlCode)
            : ErrorCallNotImplemented;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct ServiceTableEntryW
    {
        public char* ServiceName;
        public delegate* unmanaged[Stdcall]<uint, char**, void> ServiceProc;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "StartServiceCtrlDispatcherW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool StartServiceCtrlDispatcherW(ServiceTableEntryW* serviceStartTable);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "RegisterServiceCtrlHandlerExW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial nint RegisterServiceCtrlHandlerExW(
        string serviceName,
        delegate* unmanaged[Stdcall]<uint, uint, nint, nint, uint> handlerProc,
        nint context);

    [LibraryImport("advapi32.dll", EntryPoint = "SetServiceStatus", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetServiceStatus(
        nint serviceStatusHandle,
        ref GuestSystemNative.ServiceStatus serviceStatus);
}

internal static partial class GuestWindowsServiceLifetimeLog
{
    [LoggerMessage(
        EventId = 4101,
        Level = LogLevel.Information,
        Message = "Guest Windows service received OS shutdown control code {ControlCode}; draining host notification.")]
    internal static partial void OsShutdownControlReceived(ILogger logger, uint controlCode);

    [LoggerMessage(
        EventId = 4102,
        Level = LogLevel.Warning,
        Message = "Guest OS shutdown drain encountered an error before stopping host.")]
    internal static partial void OsShutdownDrainFailed(ILogger logger, Exception exception);
}
