using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.Core.Interop;

/// <summary>
/// Native AOT Win32 host power monitor using <c>PowrProf.dll</c> suspend/resume and Modern Standby
/// (AoAc) console display notifications so background services can defer VM pre-booting during sleep
/// and recover cleanly upon resume.
/// </summary>
public sealed partial class SystemPowerMonitor : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct BatteryReportingScale
    {
        public uint Granularity;
        public uint Capacity;
    }

    // Exact 76-byte layout of Win32 SYSTEM_POWER_CAPABILITIES (winnt.h).
    // All BOOLEAN fields use 1-byte unsigned byte for Native AOT blittability.
    [StructLayout(LayoutKind.Sequential)]
    internal struct SystemPowerCapabilities
    {
        public byte PowerButtonPresent;
        public byte SleepButtonPresent;
        public byte LidPresent;
        public byte SystemS1;
        public byte SystemS2;
        public byte SystemS3;
        public byte SystemS4;
        public byte SystemS5;
        public byte HiberFilePresent;
        public byte FullWake;
        public byte VideoDimPresent;
        public byte ApmPresent;
        public byte UpsPresent;
        public byte ThermalControl;
        public byte ProcessorThrottle;
        public byte ProcessorMinThrottle;
        public byte ProcessorMaxThrottle;
        public byte FastSystemS4;
        public byte Hiberboot;
        public byte WakeAlarmPresent;
        public byte AoAc;
        public byte DiskSpinDown;
        public byte HiberFileType;
        public byte AoAcConnectivitySupported;
        public byte Spare3_0;
        public byte Spare3_1;
        public byte Spare3_2;
        public byte Spare3_3;
        public byte Spare3_4;
        public byte Spare3_5;
        public byte SystemBatteriesPresent;
        public byte BatteriesAreShortTerm;
        public BatteryReportingScale BatteryScale0;
        public BatteryReportingScale BatteryScale1;
        public BatteryReportingScale BatteryScale2;
        public int AcOnLineWake;
        public int SoftLidWake;
        public int RtcWake;
        public int MinDeviceWakeState;
        public int DefaultLowLatencyWake;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct DeviceNotifySubscribeParameters
    {
        public delegate* unmanaged[Stdcall]<nint, uint, nint, uint> Callback;
        public nint Context;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PowerBroadcastSettingHeader
    {
        public Guid PowerSetting;
        public uint DataLength;
    }

    private const uint ErrorSuccess = 0u;
    private const uint DeviceNotifyCallback = 2u;
    private const uint PbtApmSuspend = 0x0004u;
    private const uint PbtApmResumeCritical = 0x0006u;
    private const uint PbtApmResumeSuspend = 0x0007u;
    private const uint PbtApmResumeAutomatic = 0x0012u;
    private const uint PbtPowerSettingChange = 0x8013u;
    private const uint PowerMonitorOff = 0u;

    private static readonly TimeSpan s_initialDisplayStateWaitTimeout = TimeSpan.FromMilliseconds(250);

    // GUID_CONSOLE_DISPLAY_STATE ({6fe69556-704a-47a0-8f24-c28d936fda47}, winnt.h)
    private static readonly Guid s_guidConsoleDisplayState =
        new(0x6fe69556u, 0x704a, 0x47a0, 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47);

    // _lifecycleLock serializes Start() and Dispose() and is NEVER acquired inside native callbacks.
    // _stateLock guards power state fields and is NEVER held across Register/Unregister or subscriber calls.
    private readonly Lock _lifecycleLock = new();
    private readonly Lock _stateLock = new();
    private readonly ManualResetEventSlim _initialDisplayStateReceived = new(initialState: false);
    private readonly IDiagnosticSink? _diagnosticSink;
    private readonly bool _useOsNotifications;

    private GCHandle _selfHandle;
    private nint _suspendResumeHandle;
    private nint _consoleDisplayHandle;
    private bool _isModernStandbyPlatform;
    private bool _apmSuspended;
    private bool _consoleDisplayOff;
    private bool _lastDispatchedSuspended;
    private bool _sawSuspendSinceLastDispatch;
    private bool _dispatchEnabled;
    private bool _dispatchQueued;
    private bool _started;
    private int _disposed;

    public event Action<bool>? PowerStateChanged;

    public SystemPowerMonitor(IDiagnosticSink? diagnosticSink = null)
        : this(useOsNotifications: true, isModernStandbyPlatform: false, initialConsoleDisplayOff: false, diagnosticSink)
    {
    }

    private SystemPowerMonitor(
        bool useOsNotifications,
        bool isModernStandbyPlatform,
        bool initialConsoleDisplayOff,
        IDiagnosticSink? diagnosticSink)
    {
        _useOsNotifications = useOsNotifications;
        _isModernStandbyPlatform = isModernStandbyPlatform;
        _consoleDisplayOff = isModernStandbyPlatform && initialConsoleDisplayOff;
        _diagnosticSink = diagnosticSink;
    }

    public bool IsModernStandbyPlatform
    {
        get
        {
            lock (_stateLock)
            {
                return _isModernStandbyPlatform;
            }
        }
    }

    public bool IsSystemSuspended
    {
        get
        {
            lock (_stateLock)
            {
                return ComputeSuspendedUnlocked();
            }
        }
    }

    internal static SystemPowerMonitor CreateManualForTesting(
        bool isModernStandbyPlatform,
        bool initialConsoleDisplayOff = false,
        IDiagnosticSink? diagnosticSink = null)
    {
        var monitor = new SystemPowerMonitor(
            useOsNotifications: false,
            isModernStandbyPlatform: isModernStandbyPlatform,
            initialConsoleDisplayOff: initialConsoleDisplayOff,
            diagnosticSink: diagnosticSink);
        monitor.Start();
        return monitor;
    }

    public unsafe void Start()
    {
        lock (_lifecycleLock)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (_started)
            {
                return;
            }

            _started = true;

            if (_useOsNotifications)
            {
                bool isAoAc = TryProbeModernStandbySupport();
                lock (_stateLock)
                {
                    _isModernStandbyPlatform = isAoAc;
                }

                _selfHandle = GCHandle.Alloc(this, GCHandleType.Normal);
                var subscribe = new DeviceNotifySubscribeParameters
                {
                    Callback = &OnPowerNotification,
                    Context = GCHandle.ToIntPtr(_selfHandle),
                };

                try
                {
                    uint suspendResult = PowerRegisterSuspendResumeNotification(
                        DeviceNotifyCallback,
                        &subscribe,
                        out nint suspendHandle);

                    if (suspendResult == ErrorSuccess && suspendHandle != nint.Zero)
                    {
                        _suspendResumeHandle = suspendHandle;
                    }
                    else
                    {
                        _diagnosticSink?.LogWarning(
                            "SystemPowerMonitor",
                            string.Create(
                                CultureInfo.InvariantCulture,
                                $"PowerRegisterSuspendResumeNotification failed with Win32 error {suspendResult}."));
                    }

                    if (isAoAc)
                    {
                        // On Windows 11, PowerSettingRegisterNotification subscribes a WNF callback that delivers
                        // the initial GUID_CONSOLE_DISPLAY_STATE asynchronously right after returning.
                        uint displayResult = PowerSettingRegisterNotification(
                            in s_guidConsoleDisplayState,
                            DeviceNotifyCallback,
                            &subscribe,
                            out nint displayHandle);

                        if (displayResult == ErrorSuccess && displayHandle != nint.Zero)
                        {
                            _consoleDisplayHandle = displayHandle;
                            // Wait briefly for the initial WNF callback so a service started during Modern Standby
                            // observes IsSystemSuspended == true before enabling dispatch and starting warm standby.
                            _ = _initialDisplayStateReceived.Wait(s_initialDisplayStateWaitTimeout);
                        }
                        else
                        {
                            _diagnosticSink?.LogWarning(
                                "SystemPowerMonitor",
                                string.Create(
                                    CultureInfo.InvariantCulture,
                                    $"PowerSettingRegisterNotification(GUID_CONSOLE_DISPLAY_STATE) failed with Win32 error {displayResult}."));
                        }
                    }
                }
                catch (Exception ex) when (ex is DllNotFoundException
                    or EntryPointNotFoundException
                    or BadImageFormatException)
                {
                    _diagnosticSink?.LogWarning(
                        "SystemPowerMonitor",
                        "PowrProf power notification APIs are unavailable on this host; running fail-open.",
                        ex);
                }

                if (_suspendResumeHandle == nint.Zero && _consoleDisplayHandle == nint.Zero && _selfHandle.IsAllocated)
                {
                    _selfHandle.Free();
                }
            }

            lock (_stateLock)
            {
                _lastDispatchedSuspended = ComputeSuspendedUnlocked();
                _sawSuspendSinceLastDispatch = false;
                _dispatchEnabled = true;
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        // Unblock Start() immediately if Dispose() is called while awaiting the initial WNF display state.
        try
        {
            _initialDisplayStateReceived.Set();
        }
        catch (ObjectDisposedException)
        {
        }

        lock (_lifecycleLock)
        {
            // PowerSettingUnregisterNotification and PowerUnregisterSuspendResumeNotification
            // synchronously wait for any in-flight native callbacks to complete before returning.
            // _stateLock is NOT held here, preventing lock-order deadlock with callbacks.
            nint displayHandle = _consoleDisplayHandle;
            _consoleDisplayHandle = nint.Zero;
            if (displayHandle != nint.Zero)
            {
                _ = PowerSettingUnregisterNotification(displayHandle);
            }

            nint suspendHandle = _suspendResumeHandle;
            _suspendResumeHandle = nint.Zero;
            if (suspendHandle != nint.Zero)
            {
                _ = PowerUnregisterSuspendResumeNotification(suspendHandle);
            }

            if (_selfHandle.IsAllocated)
            {
                _selfHandle.Free();
            }

            lock (_stateLock)
            {
                _initialDisplayStateReceived.Dispose();
            }
        }
    }

    internal bool HasPendingDispatchForTesting
    {
        get
        {
            lock (_stateLock)
            {
                return _dispatchQueued || NeedsDispatchUnlocked();
            }
        }
    }

    internal void SimulateApmSuspendForTesting() => ApplyApmSuspendState(isSuspended: true);

    internal void SimulateApmResumeForTesting() => ApplyApmSuspendState(isSuspended: false);

    internal void SimulateConsoleDisplayStateForTesting(uint displayState) =>
        ApplyConsoleDisplayState(isDisplayOff: displayState == PowerMonitorOff);

    private bool ComputeSuspendedUnlocked() =>
        _isModernStandbyPlatform ? (_apmSuspended || _consoleDisplayOff) : _apmSuspended;

    private bool TryProbeModernStandbySupport()
    {
        try
        {
            if (GetPwrCapabilities(out SystemPowerCapabilities capabilities) != 0)
            {
                return capabilities.AoAc != 0;
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException
            or EntryPointNotFoundException
            or BadImageFormatException)
        {
            _diagnosticSink?.LogWarning(
                "SystemPowerMonitor",
                "Failed to query SYSTEM_POWER_CAPABILITIES via PowrProf.dll.",
                ex);
        }

        return false;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe uint OnPowerNotification(nint context, uint type, nint setting)
    {
        try
        {
            if (context != nint.Zero)
            {
                GCHandle handle = GCHandle.FromIntPtr(context);
                if (handle.Target is SystemPowerMonitor monitor)
                {
                    monitor.ProcessNativeNotification(type, setting);
                }
            }
        }
        catch
        {
            // Never allow managed exceptions to cross the native PowrProf callback boundary.
        }

        return ErrorSuccess;
    }

    private unsafe void ProcessNativeNotification(uint type, nint setting)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        switch (type)
        {
            case PbtApmSuspend:
                ApplyApmSuspendState(isSuspended: true);
                break;

            case PbtApmResumeAutomatic:
            case PbtApmResumeSuspend:
            case PbtApmResumeCritical:
                ApplyApmSuspendState(isSuspended: false);
                break;

            case PbtPowerSettingChange when setting != nint.Zero:
                PowerBroadcastSettingHeader header = *(PowerBroadcastSettingHeader*)setting;
                if (header.PowerSetting == s_guidConsoleDisplayState && header.DataLength >= sizeof(uint))
                {
                    uint displayState = *(uint*)((byte*)setting + sizeof(PowerBroadcastSettingHeader));
                    ApplyConsoleDisplayState(isDisplayOff: displayState == PowerMonitorOff);
                }

                break;
        }
    }

    private void ApplyApmSuspendState(bool isSuspended)
    {
        bool shouldQueueDispatch;
        lock (_stateLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            _apmSuspended = isSuspended;
            if (ComputeSuspendedUnlocked())
            {
                _sawSuspendSinceLastDispatch = true;
            }

            shouldQueueDispatch = TryQueueDispatchUnlocked();
        }

        if (shouldQueueDispatch)
        {
            QueueDrain();
        }
    }

    private void ApplyConsoleDisplayState(bool isDisplayOff)
    {
        bool shouldQueueDispatch;
        lock (_stateLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || !_isModernStandbyPlatform)
            {
                return;
            }

            bool wasDisplayOff = _consoleDisplayOff;
            _consoleDisplayOff = isDisplayOff;

            // On Modern Standby platforms, transitioning physically from Off -> On/Dim proves
            // the system woke up even if an APM resume broadcast was delayed or missed.
            // Never clear _apmSuspended on On -> Dim transitions, which can race with S4 hibernate.
            if (wasDisplayOff && !isDisplayOff)
            {
                _apmSuspended = false;
            }

            if (ComputeSuspendedUnlocked())
            {
                _sawSuspendSinceLastDispatch = true;
            }

            _initialDisplayStateReceived.Set();
            shouldQueueDispatch = TryQueueDispatchUnlocked();
        }

        if (shouldQueueDispatch)
        {
            QueueDrain();
        }
    }

    private bool NeedsDispatchUnlocked()
    {
        bool currentSuspended = ComputeSuspendedUnlocked();
        return currentSuspended != _lastDispatchedSuspended
            || (!currentSuspended && _sawSuspendSinceLastDispatch);
    }

    private bool TryQueueDispatchUnlocked()
    {
        if (!_dispatchEnabled || _dispatchQueued || Volatile.Read(ref _disposed) != 0)
        {
            return false;
        }

        if (!NeedsDispatchUnlocked())
        {
            return false;
        }

        _dispatchQueued = true;
        return true;
    }

    private void QueueDrain()
    {
        ThreadPool.QueueUserWorkItem(
            static state => ((SystemPowerMonitor)state!).DrainNotifications(),
            this);
    }

    private void DrainNotifications()
    {
        while (true)
        {
            bool nextSuspended;
            lock (_stateLock)
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    _dispatchQueued = false;
                    return;
                }

                if (!NeedsDispatchUnlocked())
                {
                    _dispatchQueued = false;
                    return;
                }

                nextSuspended = ComputeSuspendedUnlocked();
                _lastDispatchedSuspended = nextSuspended;
                if (!nextSuspended)
                {
                    _sawSuspendSinceLastDispatch = false;
                }
            }

            try
            {
                PowerStateChanged?.Invoke(nextSuspended);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _diagnosticSink?.LogWarning(
                    "SystemPowerMonitor",
                    "Unhandled error in system power state change subscriber.",
                    ex);
            }
        }
    }

    [LibraryImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial byte GetPwrCapabilities(out SystemPowerCapabilities lpspc);

    [LibraryImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial uint PowerRegisterSuspendResumeNotification(
        uint flags,
        DeviceNotifySubscribeParameters* recipient,
        out nint registrationHandle);

    [LibraryImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint PowerUnregisterSuspendResumeNotification(nint registrationHandle);

    [LibraryImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial uint PowerSettingRegisterNotification(
        in Guid settingGuid,
        uint flags,
        DeviceNotifySubscribeParameters* recipient,
        out nint registrationHandle);

    [LibraryImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint PowerSettingUnregisterNotification(nint registrationHandle);
}
