using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Avalonia.Controls;
using Avalonia.Threading;
using Devolutions.MsRdpEx.Avalonia;
using MSTSCLib;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using BinaryString = MsRdpEx.Interop.BinaryString;

namespace Sandvisor.App.Rail;

public readonly record struct VirtualDesktopSize(int Width, int Height);

/// <summary>
/// Manages hidden Native AOT mstscax RAIL sessions (one per running sandbox VM).
/// Connects via the host 127.0.0.1 loopback-to-HvSocket tunnel so RAIL works even
/// in air-gapped sandboxes, launches guest targets interactively via
/// <c>Sandvisor.GuestAgent.exe --rail-exec</c>, enforces host-to-guest clipboard
/// isolation when configured, applies real host DPI scaling and full virtual
/// desktop dimensions, and attaches visual isolation borders to real app windows.
/// </summary>
public sealed partial class RailSessionManager : IDisposable
{
    private const int SmCxScreen = 0;
    private const int SmCyScreen = 1;
    private const int SmCxVirtualScreen = 78;
    private const int SmCyVirtualScreen = 79;
    private const int MinDesktopDimension = 1024;
    private const int MaxDesktopDimension = 8192;
    private const uint MinDesktopScalePercent = 100u;
    private const uint MaxDesktopScalePercent = 500u;
    private const uint DeviceScale100Percent = 100u;
    private const uint DeviceScale140Percent = 140u;
    private const uint DeviceScale180Percent = 180u;
    private const uint MinPhysicalDimensionMm = 10u;
    private const uint MaxPhysicalDimensionMm = 10000u;
    private const uint MonitorDefaultToPrimary = 1u;
    private const uint MonitorDefaultToNearest = 2u;
    private const int MdtEffectiveDpi = 0;

    private readonly IRailStaDispatcher _staDispatcher;
    private readonly RollingDiagnosticLogger? _diagnosticLogger;
    private readonly long _workerStartTimestamp;
    private readonly SandboxBorderManager _borderManager;
    private readonly ConcurrentDictionary<string, RailSessionInstance> _sessions = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<RailSessionInstance, byte> _liveInstances = new();
    private bool _disposed;

    internal RailSessionManager(
        IRailStaDispatcher staDispatcher,
        RollingDiagnosticLogger? diagnosticLogger = null,
        long workerStartTimestamp = 0)
    {
        ArgumentNullException.ThrowIfNull(staDispatcher);
        _staDispatcher = staDispatcher;
        _diagnosticLogger = diagnosticLogger;
        _workerStartTimestamp = workerStartTimestamp != 0 ? workerStartTimestamp : Stopwatch.GetTimestamp();
        _borderManager = new SandboxBorderManager(diagnosticLogger);
        _borderManager.VisibleWindowCountChanged += OnBorderVisibleWindowCountChanged;
    }

    public event Action<string, int>? WindowCountChanged;
    public event Action<string, string>? SessionError;
    public event Action<string, int, int>? SessionDisconnected;

    internal static int TryReadExtendedDisconnectReason(IMsRdpClient10? client)
    {
        if (client is null)
        {
            return 0;
        }

        try
        {
            return (int)client.ExtendedDisconnectReason;
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException)
        {
            return 0;
        }
    }

    public static bool IsUnexpectedDisconnectReason(int disconnectReason, int extendedDisconnectReason)
    {
        bool isProtocolOrOomExtended = extendedDisconnectReason == 6
            || (extendedDisconnectReason >= 0x1000 && extendedDisconnectReason <= 0x7FFF);
        if (isProtocolOrOomExtended)
        {
            return true;
        }

        if (disconnectReason is 0 or 1)
        {
            return false;
        }

        bool isBenignExtended = extendedDisconnectReason is 1 or 2 or 11 or 12 or 25 or 26;
        if (disconnectReason == 2)
        {
            return extendedDisconnectReason != 0 && !isBenignExtended;
        }

        if ((disconnectReason & 0xFF) == 3)
        {
            return !isBenignExtended;
        }

        return true;
    }

    internal const int MaxRemoteProgramDisplayLength = 128;

    internal static string SanitizeGuestProgramDisplayName(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return string.Empty;
        }

        Span<char> buffer = stackalloc char[Math.Min(raw.Length, MaxRemoteProgramDisplayLength)];
        int written = 0;
        for (int i = 0; i < raw.Length && written < buffer.Length; i++)
        {
            char ch = raw[i];
            if (ch < 0x20 || ch == 0x7F)
            {
                continue;
            }

            buffer[written++] = ch;
        }

        return new string(buffer[..written]);
    }

    private void OnBorderVisibleWindowCountChanged(string sandboxId, int count)
    {
        if (count > 0 && _sessions.TryGetValue(sandboxId, out RailSessionInstance? session))
        {
            session.RecordFirstWindowVisibleIfNeeded();
        }

        WindowCountChanged?.Invoke(sandboxId, count);
    }

    public async Task ConnectAndLaunchAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        string? guestExecutablePath,
        string? guestFilePath,
        string? guestWorkingDirectory,
        string? arguments,
        int gracePeriodSeconds = 30,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(sandbox);
        ArgumentNullException.ThrowIfNull(redirection);

        DeviceRedirectionSettings effectiveRedirection = sandbox.EffectiveRedirection ?? redirection;

        if (_sessions.TryGetValue(sandbox.SandboxId, out RailSessionInstance? existing) && existing.IsConnected)
        {
            if (!string.IsNullOrWhiteSpace(guestExecutablePath) || !string.IsNullOrWhiteSpace(guestFilePath))
            {
                await existing.LaunchRemoteProgramAsync(
                    guestExecutablePath,
                    guestFilePath,
                    guestWorkingDirectory,
                    arguments,
                    gracePeriodSeconds,
                    cancellationToken);
            }

            return;
        }

        if (_sessions.TryRemove(sandbox.SandboxId, out RailSessionInstance? stale))
        {
            await DisposeSessionOnUiThreadAsync(stale);
        }

        string password = string.IsNullOrEmpty(sandbox.ProtectedPasswordBase64)
            ? string.Empty
            : DpapiProtector.UnprotectString(sandbox.ProtectedPasswordBase64);

        RailSessionInstance instance = await _staDispatcher.InvokeAsync(() =>
        {
            var created = new RailSessionInstance(
                sandbox,
                effectiveRedirection,
                password,
                _staDispatcher,
                _borderManager,
                _diagnosticLogger,
                _workerStartTimestamp,
                count => WindowCountChanged?.Invoke(sandbox.SandboxId, count),
                err => SessionError?.Invoke(sandbox.SandboxId, err),
                (reason, extendedReason) =>
                {
                    _sessions.TryRemove(sandbox.SandboxId, out _);
                    SessionDisconnected?.Invoke(sandbox.SandboxId, reason, extendedReason);
                },
                disposedInstance => _liveInstances.TryRemove(disposedInstance, out _));
            _liveInstances[created] = 0;
            _sessions[sandbox.SandboxId] = created;
            created.StartHost();
            return created;
        }).ConfigureAwait(false);

        try
        {
            await instance.WaitForLoginAsync(cancellationToken);
        }
        catch
        {
            if (_sessions.TryRemove(new KeyValuePair<string, RailSessionInstance>(sandbox.SandboxId, instance)))
            {
                await DisposeSessionOnUiThreadAsync(instance);
            }

            throw;
        }

        if (!string.IsNullOrWhiteSpace(guestExecutablePath) || !string.IsNullOrWhiteSpace(guestFilePath))
        {
            await instance.LaunchRemoteProgramAsync(
                guestExecutablePath,
                guestFilePath,
                guestWorkingDirectory,
                arguments,
                gracePeriodSeconds,
                cancellationToken);
        }
    }

    public async Task DisconnectSandboxAsync(string sandboxId)
    {
        if (_sessions.TryRemove(sandboxId, out RailSessionInstance? session))
        {
            await DisposeSessionOnUiThreadAsync(session);
        }
    }

    public void UpdateBorderColor(string sandboxId, string accentColorHex, string? sandboxLabel = null)
    {
        void ApplyOnUiThread()
        {
            if (_sessions.TryGetValue(sandboxId, out RailSessionInstance? session))
            {
                session.UpdateAppearance(accentColorHex, sandboxLabel);
            }

            _borderManager.UpdateAccentColor(sandboxId, accentColorHex, sandboxLabel);
        }

        if (_staDispatcher.CheckAccess())
        {
            ApplyOnUiThread();
        }
        else
        {
            _staDispatcher.Post(ApplyOnUiThread);
        }
    }

    public int GetTrackedWindowCount(string sandboxId)
    {
        return _borderManager.GetVisibleWindowCount(sandboxId);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _borderManager.VisibleWindowCountChanged -= OnBorderVisibleWindowCountChanged;

        HashSet<RailSessionInstance> toDispose = [];
        foreach (string id in _sessions.Keys.ToArray())
        {
            if (_sessions.TryRemove(id, out RailSessionInstance? session))
            {
                toDispose.Add(session);
            }
        }

        // Also drain any disconnected instances already removed from _sessions whose posted
        // Dispose() callback has not yet executed before shutdown.
        foreach (RailSessionInstance live in _liveInstances.Keys.ToArray())
        {
            if (_liveInstances.TryRemove(live, out _))
            {
                toDispose.Add(live);
            }
        }

        void DisposeAllOnUiThread()
        {
            foreach (RailSessionInstance session in toDispose)
            {
                session.Dispose();
            }

            _borderManager.Dispose();
        }

        if (_staDispatcher.CheckAccess())
        {
            DisposeAllOnUiThread();
        }
        else
        {
            _staDispatcher.Post(DisposeAllOnUiThread);
        }
    }

    public static string BuildRailExecArguments(
        string? executablePath,
        string? filePath,
        string? workingDirectory,
        string? arguments,
        int gracePeriodSeconds = 30,
        string? railTrackerPipeName = null)
    {
        var sb = new StringBuilder("--rail-exec");

        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            sb.Append(" --exe ");
            sb.Append(QuoteWindowsArgument(executablePath.Trim()));
        }
        else if (!string.IsNullOrWhiteSpace(filePath))
        {
            sb.Append(" --file ");
            sb.Append(QuoteWindowsArgument(filePath.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(workingDirectory))
        {
            sb.Append(" --workdir ");
            sb.Append(QuoteWindowsArgument(workingDirectory.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(arguments))
        {
            sb.Append(" --args ");
            sb.Append(QuoteWindowsArgument(arguments.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(railTrackerPipeName))
        {
            sb.Append(" --pipe ");
            sb.Append(QuoteWindowsArgument(railTrackerPipeName.Trim()));
        }

        int clampedGrace = Math.Max(0, gracePeriodSeconds);
        sb.Append(" --grace-seconds ");
        sb.Append(clampedGrace.ToString(CultureInfo.InvariantCulture));

        return sb.ToString();
    }

    public static VirtualDesktopSize QueryVirtualDesktopSize()
    {
        int rawWidth = GetSystemMetrics(SmCxVirtualScreen);
        int rawHeight = GetSystemMetrics(SmCyVirtualScreen);

        if (rawWidth <= 0)
        {
            rawWidth = GetSystemMetrics(SmCxScreen);
        }

        if (rawHeight <= 0)
        {
            rawHeight = GetSystemMetrics(SmCyScreen);
        }

        return NormalizeVirtualDesktopSize(rawWidth, rawHeight);
    }

    public static VirtualDesktopSize NormalizeVirtualDesktopSize(int rawWidth, int rawHeight)
    {
        int width = Math.Clamp(rawWidth, MinDesktopDimension, MaxDesktopDimension) & ~1;
        int height = Math.Clamp(rawHeight, MinDesktopDimension, MaxDesktopDimension) & ~1;
        return new VirtualDesktopSize(width, height);
    }

    internal static uint QueryDesktopScaleFactorPercent()
    {
        nint primaryMonitor = MonitorFromPoint(default, MonitorDefaultToPrimary);
        if (TryQueryMonitorScaleFactorPercent(primaryMonitor, out uint monitorScale))
        {
            return monitorScale;
        }

        uint dpi = GetDpiForSystem();
        if (dpi == 0)
        {
            return MinDesktopScalePercent;
        }

        return NormalizeDesktopScaleFactorPercent((uint)Math.Round(dpi * 100.0 / 96.0));
    }

    internal static uint NormalizeDesktopScaleFactorPercent(uint scalePercent)
    {
        return Math.Clamp(scalePercent, MinDesktopScalePercent, MaxDesktopScalePercent);
    }

    internal static uint ResolveDeviceScaleFactorPercent(uint desktopScalePercent)
    {
        // Matches MS-RDPBCGR 2.2.1.3.2 (valid discrete values: 100, 140, 180) and
        // Windows 11 mstscax.dll GetMonitorDimensions thresholds (<=129 -> 100, <=169 -> 140, >=170 -> 180).
        uint normalizedDesktopScale = NormalizeDesktopScaleFactorPercent(desktopScalePercent);
        if (normalizedDesktopScale <= 129u)
        {
            return DeviceScale100Percent;
        }

        if (normalizedDesktopScale <= 169u)
        {
            return DeviceScale140Percent;
        }

        return DeviceScale180Percent;
    }

    internal static uint ComputePhysicalDimensionMillimeters(int pixelDimension, uint desktopScalePercent)
    {
        uint normalizedScale = NormalizeDesktopScaleFactorPercent(desktopScalePercent);
        double effectiveDpi = 96.0 * normalizedScale / 100.0;
        uint millimeters = (uint)Math.Round(Math.Max(1, pixelDimension) * 25.4 / effectiveDpi);
        return Math.Clamp(millimeters, MinPhysicalDimensionMm, MaxPhysicalDimensionMm);
    }

    internal static bool ConfigureClientSettings(
        IMsRdpClient10 client,
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        string password,
        VirtualDesktopSize desktopSize,
        uint scalePercent,
        RollingDiagnosticLogger? diagnosticLogger = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(sandbox);
        ArgumentNullException.ThrowIfNull(redirection);
        ArgumentNullException.ThrowIfNull(password);

        DeviceRedirectionSettings effectiveRedirection = sandbox.EffectiveRedirection ?? redirection;
        bool isFullDesktopMode = sandbox.UseFullDesktopRdp;
        uint normalizedDesktopScale = NormalizeDesktopScaleFactorPercent(scalePercent);
        uint deviceScalePercent = ResolveDeviceScaleFactorPercent(normalizedDesktopScale);

        client.Server = new BinaryString("127.0.0.1");
        client.UserName = new BinaryString(string.IsNullOrWhiteSpace(sandbox.GuestUsername)
            ? SandvisorConstants.DefaultGuestUsername
            : sandbox.GuestUsername);
        client.DesktopWidth = desktopSize.Width;
        client.DesktopHeight = desktopSize.Height;

        IMsRdpClientAdvancedSettings8 adv = client.AdvancedSettings9;
        adv.RDPPort = sandbox.LocalRdpTunnelPort;
        adv.EnableCredSspSupport = true;
        adv.AuthenticationLevel = 0; // Local loopback-to-HvSocket tunnel; skip untrusted CA dialog
        adv.SmartSizing = isFullDesktopMode;
        adv.RedirectClipboard = effectiveRedirection.Clipboard != ClipboardMode.Disabled;
        adv.AudioRedirectionMode = effectiveRedirection.RedirectAudioOutput ? 0u : 2u;
        adv.AudioCaptureRedirectionMode = effectiveRedirection.RedirectMicrophone;
        adv.RedirectPrinters = effectiveRedirection.RedirectPrinters;
        adv.RedirectPorts = effectiveRedirection.RedirectComPorts;
        adv.RedirectDrives = false;
        adv.RedirectSmartCards = false;
        adv.RedirectDevices = false;
        adv.RedirectPOSDevices = false;

        // Do not set adv.DisableRdpdr = 1. In Windows 11 mstscax.dll, DisableRDPDR skips
        // CRdpDeviceRedirectionConfig registration (leaving m_spRdpDrConfig null), which causes
        // DynVCPluginLoader to abort with E_POINTER before loading RDPGFX and RemoteApp dynamic
        // virtual channels, breaking RAIL seamless sessions. Keep granular per-device flags
        // explicitly disabled above and below instead.
        adv.Compress = 1;
        adv.BitmapPeristence = 1;
        adv.EnableAutoReconnect = false;
        adv.MaxReconnectAttempts = 0;
        adv.DisplayConnectionBar = false;
        if (!isFullDesktopMode)
        {
            // Prevent mstscax from calling SetParent(UIMainClass, NULL) on multi-monitor UseMultimon start.
            adv.ContainerHandledFullScreen = 1;
        }

        if (!isFullDesktopMode)
        {
            client.SecuredSettings3.KeyboardHookMode = 0;
        }

        if (MSTSCLibExtensions.TryGetInterface(client, out IMsRdpClientNonScriptable5? nonScriptable5) && nonScriptable5 is not null)
        {
            nonScriptable5.UseMultimon = !isFullDesktopMode;
            nonScriptable5.DisableRemoteAppCapsCheck = true;
            nonScriptable5.AllowPromptingForCredentials = false;
            nonScriptable5.DisableConnectionBar = true;
            nonScriptable5.RedirectDynamicDevices = false;
            nonScriptable5.RedirectDynamicDrives = false;
        }

        if (MSTSCLibExtensions.TryGetInterface(client, out IMsRdpClientNonScriptable? nonScriptable) && nonScriptable is not null)
        {
            nonScriptable.ClearTextPassword = new BinaryString(password);
        }

        bool manualClipboardSyncActive = false;
        if (!MSTSCLibExtensions.TryGetInterface(client, out IMsRdpExtendedSettings? extended) || extended is null)
        {
            throw new InvalidOperationException(
                "IMsRdpExtendedSettings is unavailable on mstscax; refusing to connect because RDP Server Redirection PDU processing cannot be disabled.");
        }

        // Fail closed against guest-initiated RDP Server Redirection PDUs (MS-RDPBCGR), which would
        // otherwise cause the host RAIL worker to reconnect off-loopback using the host network stack.
        NativeHiddenRailHost.DisableServerRedirectionPduProcessingFailClosed(extended, diagnosticLogger);

        // Per MS-RDPBCGR 2.2.1.3.2 (TS_UD_CS_CORE), the server ignores DesktopScaleFactor
        // unless DeviceScaleFactor is also set to a valid discrete value (100, 140, or 180).
        extended.SetProperty(new BinaryString("DesktopScaleFactor"), normalizedDesktopScale);
        extended.SetProperty(new BinaryString("DeviceScaleFactor"), deviceScalePercent);
        extended.SetProperty(new BinaryString("EnableHardwareMode"), true);
        extended.SetProperty(new BinaryString("EnableLocationRedirection"), false);

        // Drop incoming Server Pointer Position Update PDUs (TS_POINTERPOSATTRIBUTE) so
        // programmatic SendInput/SetCursorPos calls inside the sandbox never warp the host cursor.
        try
        {
            extended.SetProperty(new BinaryString("IgnoreServerGeneratedMouseMoves"), true);
        }
        catch (Exception ex) when (ex is COMException
            or InvalidCastException
            or NotSupportedException
            or ArgumentException
            or NotImplementedException)
        {
            diagnosticLogger?.Warning(
                "RailSession",
                $"IgnoreServerGeneratedMouseMoves=true skipped on mstscax: {ex.Message}");
        }

        if (effectiveRedirection.Clipboard == ClipboardMode.HostToGuestOnly)
        {
            manualClipboardSyncActive = TryEnableManualClipboardSyncFailClosed(
                client,
                adv,
                extended,
                diagnosticLogger);
        }
        else if (effectiveRedirection.Clipboard == ClipboardMode.Bidirectional)
        {
            try
            {
                extended.SetProperty(new BinaryString("ManualClipboardSyncEnabled"), false);
            }
            catch (Exception ex) when (ex is COMException or InvalidCastException or NotSupportedException)
            {
                diagnosticLogger?.Debug(
                    "RailClipboard",
                    $"ManualClipboardSyncEnabled=false reset skipped: {ex.Message}");
            }
        }

        ITSRemoteProgram3 remoteProgram = client.RemoteProgram3;
        remoteProgram.RemoteProgramMode = !isFullDesktopMode;
        return manualClipboardSyncActive;
    }

    private static bool TryEnableManualClipboardSyncFailClosed(
        IMsRdpClient10 client,
        IMsRdpClientAdvancedSettings8 adv,
        IMsRdpExtendedSettings extended,
        RollingDiagnosticLogger? diagnosticLogger)
    {
        try
        {
            // Verify IMsRdpClientNonScriptable7 is exposed by mstscax (without dereferencing .Clipboard
            // pre-Connect(), which can fail before the cliprdr channel initializes).
            if (!MSTSCLibExtensions.TryGetInterface(client, out IMsRdpClientNonScriptable7? ns7) || ns7 is null)
            {
                adv.RedirectClipboard = false;
                diagnosticLogger?.Warning(
                    "RailClipboard",
                    "IMsRdpClientNonScriptable7 unavailable on mstscax; disabling clipboard redirection to fail closed for HostToGuestOnly.");
                return false;
            }

            extended.SetProperty(new BinaryString("ManualClipboardSyncEnabled"), true);
            object? readback = extended.GetProperty(new BinaryString("ManualClipboardSyncEnabled"));
            bool confirmed = readback is not null && Convert.ToBoolean(readback, CultureInfo.InvariantCulture);
            if (!confirmed)
            {
                adv.RedirectClipboard = false;
                diagnosticLogger?.Warning(
                    "RailClipboard",
                    "ManualClipboardSyncEnabled readback did not confirm true; disabling clipboard redirection to fail closed for HostToGuestOnly.");
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is COMException or InvalidCastException or FormatException or NotSupportedException)
        {
            adv.RedirectClipboard = false;
            diagnosticLogger?.Warning(
                "RailClipboard",
                "Failed to enable ManualClipboardSyncEnabled on mstscax; disabling clipboard redirection to fail closed for HostToGuestOnly.",
                ex);
            return false;
        }
    }

    private static bool TryQueryMonitorScaleFactorPercent(nint hMonitor, out uint scalePercent)
    {
        if (hMonitor != nint.Zero
            && GetDpiForMonitor(hMonitor, MdtEffectiveDpi, out uint dpiX, out _) == 0
            && dpiX > 0)
        {
            scalePercent = NormalizeDesktopScaleFactorPercent((uint)Math.Round(dpiX * 100.0 / 96.0));
            return true;
        }

        scalePercent = MinDesktopScalePercent;
        return false;
    }

    private static string QuoteWindowsArgument(string value)
    {
        var sb = new StringBuilder(value.Length + 4);
        sb.Append('"');
        int backslashCount = 0;

        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c == '\\')
            {
                backslashCount++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashCount * 2 + 1);
                sb.Append('"');
                backslashCount = 0;
            }
            else
            {
                if (backslashCount > 0)
                {
                    sb.Append('\\', backslashCount);
                    backslashCount = 0;
                }

                sb.Append(c);
            }
        }

        if (backslashCount > 0)
        {
            sb.Append('\\', backslashCount * 2);
        }

        sb.Append('"');
        return sb.ToString();
    }

    private Task DisposeSessionOnUiThreadAsync(RailSessionInstance session)
    {
        if (_staDispatcher.CheckAccess())
        {
            session.Dispose();
            return Task.CompletedTask;
        }

        return _staDispatcher.InvokeAsync(session.Dispose);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetDpiForSystem();

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetSystemMetrics(int nIndex);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint MonitorFromPoint(NativePoint pt, uint dwFlags);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint MonitorFromWindow(nint hwnd, uint dwFlags);

    [LibraryImport("shcore.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetDpiForMonitor(nint hmonitor, int dpiType, out uint dpiX, out uint dpiY);

    private interface IFullDesktopHost : IDisposable
    {
        void UpdateTitle(string sandboxName);

        void OnLoginCompleted();
    }

    private sealed class RailSessionInstance : IDisposable
    {
        private const int MaxTrackedRailWindows = 512;
        private static readonly TimeSpan s_remoteProgramErrorCooldown = TimeSpan.FromSeconds(2);

        private RunningSandboxInfo _sandbox;
        private readonly DeviceRedirectionSettings _redirection;
        private readonly string _password;
        private readonly IRailStaDispatcher _staDispatcher;
        private readonly SandboxBorderManager _borderManager;
        private readonly RollingDiagnosticLogger? _diagnosticLogger;
        private readonly long _workerStartTimestamp;
        private readonly Action<int> _onWindowCountChanged;
        private readonly Action<string> _onError;
        private readonly Action<int, int> _onDisconnected;
        private readonly Action<RailSessionInstance> _onDisposed;
        private readonly TaskCompletionSource _loginCompletedTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly HashSet<nint> _trackedWindows = [];
        private long _lastRemoteProgramErrorTicks;
        private long _connectStartTimestamp;
        private long _loginCompletedTimestamp;
        private int _firstWindowTimingLogged;

        [SuppressMessage(
            "Performance",
            "CA1859:Use concrete types when possible for improved performance",
            Justification = "Keep Avalonia FullDesktopHostAdapter types isolated from headless RAIL workers.")]
        private IFullDesktopHost? _fullDesktopHost;
        private NativeHiddenRailHost? _nativeHost;
        private IMsRdpClient10? _client;
        private IMsRdpClipboard? _rdpClipboard;
        private RdpClientEventSubscription? _subscription;
        private HostToGuestClipboardSync? _clipboardSync;
        private int _disconnectHandled;
        private int _disconnectNotified;
        private bool _manualClipboardSyncActive;
        private bool _isConnected;
        private bool _disposed;

        private bool IsFullDesktopMode => _sandbox.UseFullDesktopRdp;

        public RailSessionInstance(
            RunningSandboxInfo sandbox,
            DeviceRedirectionSettings redirection,
            string password,
            IRailStaDispatcher staDispatcher,
            SandboxBorderManager borderManager,
            RollingDiagnosticLogger? diagnosticLogger,
            long workerStartTimestamp,
            Action<int> onWindowCountChanged,
            Action<string> onError,
            Action<int, int> onDisconnected,
            Action<RailSessionInstance> onDisposed)
        {
            _sandbox = sandbox;
            _redirection = redirection;
            _password = password;
            _staDispatcher = staDispatcher;
            _borderManager = borderManager;
            _diagnosticLogger = diagnosticLogger;
            _workerStartTimestamp = workerStartTimestamp;
            _onWindowCountChanged = onWindowCountChanged;
            _onError = onError;
            _onDisconnected = onDisconnected;
            _onDisposed = onDisposed;
        }

        public bool IsConnected => _isConnected && !_disposed;

        public int TrackedWindowCount => _trackedWindows.Count;

        public void RecordFirstWindowVisibleIfNeeded()
        {
            if (Interlocked.Exchange(ref _firstWindowTimingLogged, 1) != 0)
            {
                return;
            }

            long now = Stopwatch.GetTimestamp();
            long loginTs = Volatile.Read(ref _loginCompletedTimestamp);
            double loginToFirstWindowMs = loginTs != 0
                ? Stopwatch.GetElapsedTime(loginTs, now).TotalMilliseconds
                : -1;
            double startToFirstWindowMs = Stopwatch.GetElapsedTime(_workerStartTimestamp, now).TotalMilliseconds;

            _diagnosticLogger?.Info(
                "StartupTiming",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"FirstWindow sandbox='{_sandbox.SandboxId}' fullDesktop={IsFullDesktopMode} loginToFirstWindowMs={loginToFirstWindowMs:F0} startToFirstWindowMs={startToFirstWindowMs:F0}."));
        }

        public void UpdateAppearance(string accentColorHex, string? sandboxLabel)
        {
            if (_disposed)
            {
                return;
            }

            string nextHex = string.IsNullOrWhiteSpace(accentColorHex)
                ? _sandbox.BorderAccentHex
                : accentColorHex.Trim();
            string nextName = string.IsNullOrWhiteSpace(sandboxLabel)
                ? _sandbox.Name
                : sandboxLabel.Trim();

            _sandbox = _sandbox with
            {
                BorderAccentHex = nextHex,
                Name = nextName,
            };

            _fullDesktopHost?.UpdateTitle(nextName);
        }

        public void StartHost()
        {
            if (IsFullDesktopMode)
            {
                StartFullDesktopHost();
                return;
            }

            StartNativeHiddenRailHost();
        }

        public async Task WaitForLoginAsync(CancellationToken cancellationToken)
        {
            using CancellationTokenRegistration reg = cancellationToken.Register(
                () => _loginCompletedTcs.TrySetCanceled(cancellationToken));
            await _loginCompletedTcs.Task;
        }

        public Task LaunchRemoteProgramAsync(
            string? executablePath,
            string? filePath,
            string? workingDirectory,
            string? arguments,
            int gracePeriodSeconds,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Full-desktop maintenance sessions present the complete Windows 11 desktop
            // rather than spawning individual RAIL application windows.
            if (IsFullDesktopMode)
            {
                return Task.CompletedTask;
            }

            if (string.IsNullOrWhiteSpace(executablePath) && string.IsNullOrWhiteSpace(filePath))
            {
                return Task.CompletedTask;
            }

            string railExecArgs = BuildRailExecArguments(
                executablePath,
                filePath,
                workingDirectory,
                arguments,
                gracePeriodSeconds,
                _sandbox.GuestRailTrackerPipeName);

            return _staDispatcher.InvokeAsync(() =>
            {
                if (_client is null || _disposed)
                {
                    throw new InvalidOperationException(SandvisorLocalizer.Get("RailErr.SessionNotActive"));
                }

                string guestAgentPath = string.IsNullOrWhiteSpace(_sandbox.GuestAgentExecutablePath)
                    ? SandvisorConstants.GuestAgentInstalledPath
                    : _sandbox.GuestAgentExecutablePath;

                _diagnosticLogger?.Debug(
                    "RailSession",
                    $"ServerStartProgram sandbox='{_sandbox.SandboxId}' exe='{executablePath}' file='{filePath}' workdir='{workingDirectory}' graceSeconds={gracePeriodSeconds}.");

                ITSRemoteProgram3 remoteProgram = _client.RemoteProgram3;
                remoteProgram.ServerStartProgram(
                    new BinaryString(guestAgentPath),
                    new BinaryString(string.Empty),
                    new BinaryString(workingDirectory ?? string.Empty),
                    false,
                    new BinaryString(railExecArgs),
                    false);

                ScheduleProcessRailWindowScan();
            });
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _isConnected = false;

            CleanupTrackedWindows();

            // Cancel retry timers and release any cached IMsRdpClipboard RCW BEFORE disconnecting
            // or tearing down _nativeHost / OleUninitialize.
            _clipboardSync?.Dispose();
            _clipboardSync = null;
            _rdpClipboard = null;

            _subscription?.Dispose();
            _subscription = null;

            if (_fullDesktopHost is not null)
            {
                _fullDesktopHost.Dispose();
                _fullDesktopHost = null;
            }
            else if (_client is not null)
            {
                try
                {
                    if (_client.Connected != 0)
                    {
                        _client.Disconnect();
                    }
                }
                catch (Exception ex) when (ex is COMException or InvalidOperationException)
                {
                    _diagnosticLogger?.Debug("RailSession", $"IMsRdpClient10.Disconnect ignored on dispose: {ex.Message}");
                }
            }

            _client = null;
            _nativeHost?.Dispose();
            _nativeHost = null;
            _loginCompletedTcs.TrySetCanceled();
            _onDisposed(this);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private void StartFullDesktopHost()
        {
            _fullDesktopHost = new FullDesktopHostAdapter(
                _sandbox,
                _redirection,
                _password,
                _diagnosticLogger,
                onClientConfigured: (client, manualClipboardSync) =>
                {
                    _client = client;
                    _manualClipboardSyncActive = manualClipboardSync;
                    SubscribeToClientEvents(client, subscribeLoginCompleted: false);
                    Volatile.Write(ref _connectStartTimestamp, Stopwatch.GetTimestamp());
                },
                onLoginCompleted: () => OnLoginCompleted(this, EventArgs.Empty),
                onError: ex =>
                {
                    _loginCompletedTcs.TrySetException(ex);
                    _onError(ex.Message);
                },
                onWindowClosed: () =>
                {
                    if (_disposed)
                    {
                        return;
                    }

                    Interlocked.Exchange(ref _disconnectHandled, 1);
                    _diagnosticLogger?.Info("RailSession", $"Full-desktop editor window closed by user for sandbox='{_sandbox.SandboxId}'.");
                    _isConnected = false;
                    _onWindowCountChanged(0);
                    _staDispatcher.Post(Dispose);
                    NotifyDisconnectedOnce(disconnectReason: 1, extendedDisconnectReason: 0);
                },
                onViewDisconnected: () =>
                {
                    _diagnosticLogger?.Info("RailSession", $"RdpClientView.Disconnected raised for sandbox='{_sandbox.SandboxId}'.");
                    _isConnected = false;
                    CleanupTrackedWindows();
                    _onWindowCountChanged(0);
                    _staDispatcher.Post(Dispose);
                    NotifyDisconnectedOnce(disconnectReason: 0, extendedDisconnectReason: 0);
                },
                isSessionActive: () => !_disposed && _isConnected);
        }

        private void StartNativeHiddenRailHost()
        {
            try
            {
                _borderManager.SetProcessRailAutoDiscovery(_sandbox.SandboxId, _sandbox.Name, _sandbox.BorderAccentHex);

                _nativeHost = new NativeHiddenRailHost(_diagnosticLogger, _sandbox.SandboxId);
                _nativeHost.Start();

                _client = _nativeHost.Client
                    ?? throw new InvalidOperationException(SandvisorLocalizer.Get("RailErr.SessionNotActive"));

                VirtualDesktopSize desktopSize = QueryVirtualDesktopSize();
                uint scalePercent = QueryDesktopScaleFactorPercent();
                uint deviceScalePercent = ResolveDeviceScaleFactorPercent(scalePercent);
                _manualClipboardSyncActive = ConfigureClientSettings(
                    _client,
                    _sandbox,
                    _redirection,
                    _password,
                    desktopSize,
                    scalePercent,
                    _diagnosticLogger);
                SubscribeToClientEvents(_client, subscribeLoginCompleted: true);

                Volatile.Write(ref _connectStartTimestamp, Stopwatch.GetTimestamp());
                _diagnosticLogger?.Info(
                    "RailSession",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Connecting native headless RAIL session sandbox='{_sandbox.SandboxId}' port={_sandbox.LocalRdpTunnelPort} desktop={desktopSize.Width}x{desktopSize.Height} scale={scalePercent}% deviceScale={deviceScalePercent}% hostHwnd=0x{_nativeHost.HostWindowHandle:X}."));

                _client.Connect();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _diagnosticLogger?.Error(
                    "RailSession",
                    $"Failed to start native headless RAIL session for sandbox='{_sandbox.SandboxId}'.",
                    ex);
                _loginCompletedTcs.TrySetException(ex);
                _onError(ex.Message);
            }
        }

        private void SubscribeToClientEvents(IMsRdpClient10 client, bool subscribeLoginCompleted)
        {
            _subscription = client.Subscribe();
            _subscription.Connecting += () =>
            {
                _diagnosticLogger?.Debug("RailEvents", $"OnConnecting sandbox='{_sandbox.SandboxId}'.");
            };
            _subscription.Connected += () =>
            {
                _diagnosticLogger?.Debug("RailEvents", $"OnConnected sandbox='{_sandbox.SandboxId}'.");
            };
            if (subscribeLoginCompleted)
            {
                _subscription.LoginCompleted += () => OnLoginCompleted(this, EventArgs.Empty);
            }

            _subscription.AuthenticationWarningDisplayed += () =>
            {
                _diagnosticLogger?.Warning("RailEvents", $"AuthenticationWarningDisplayed sandbox='{_sandbox.SandboxId}'.");
            };
            _subscription.FullScreenRequested += () =>
            {
                // Deliberately ignore fullscreen requests so the hidden host container is never shown or moved.
                _diagnosticLogger?.Debug("RailEvents", $"Ignored FullScreenRequested sandbox='{_sandbox.SandboxId}' fullDesktop={IsFullDesktopMode}.");
            };
            _subscription.LeaveFullScreenRequested += () =>
            {
                _diagnosticLogger?.Debug("RailEvents", $"Ignored LeaveFullScreenRequested sandbox='{_sandbox.SandboxId}'.");
            };
            _subscription.EnteredFullScreen += () =>
            {
                _diagnosticLogger?.Warning("RailEvents", $"Ignored EnteredFullScreen sandbox='{_sandbox.SandboxId}' fullDesktop={IsFullDesktopMode}.");
            };
            _subscription.LeftFullScreen += () =>
            {
                _diagnosticLogger?.Debug("RailEvents", $"Ignored LeftFullScreen sandbox='{_sandbox.SandboxId}'.");
            };
            _subscription.RemoteWindowDisplayed += OnRemoteWindowDisplayed;
            _subscription.RemoteProgramResultReceived += OnRemoteProgramResultReceived;
            _subscription.FatalError += code =>
            {
                string message = SandvisorLocalizer.Format("RailErr.FatalError", code);
                _diagnosticLogger?.Error("RailEvents", $"FatalError code={code} sandbox='{_sandbox.SandboxId}': {message}");
                _loginCompletedTcs.TrySetException(new InvalidOperationException(message));
                _onError(message);
            };
            _subscription.LogonError += code =>
            {
                // Microsoft IMsTscAxEvents::OnLogonError emits informational/progress codes:
                // -2 = LOGON_MSG_SESSION_CONTINUE (normal logon progress), -6 = LOGON_MSG_RECONNECT_SHOWN.
                if (code is -2 or -6 or 0)
                {
                    _diagnosticLogger?.Debug("RailEvents", $"Informational LogonError code={code} sandbox='{_sandbox.SandboxId}'.");
                    return;
                }

                string message = SandvisorLocalizer.Format("RailErr.LogonFailed", code);
                _diagnosticLogger?.Error("RailEvents", $"LogonError code={code} sandbox='{_sandbox.SandboxId}': {message}");
                _loginCompletedTcs.TrySetException(new InvalidOperationException(message));
                _onError(message);
            };
            _subscription.Disconnected += reason =>
            {
                int extendedReason = TryReadExtendedDisconnectReason(_client);
                HandleClientDisconnected(
                    eventSource: "Disconnected",
                    reason: reason,
                    extendedReason: extendedReason,
                    detailMessage: null);
            };
            _subscription.DisconnectedWithDetails += (_, args) =>
            {
                int extendedReason = args.ExtendedDisconnectReason ?? TryReadExtendedDisconnectReason(_client);
                HandleClientDisconnected(
                    eventSource: "DisconnectedWithDetails",
                    reason: args.DisconnectReason,
                    extendedReason: extendedReason,
                    detailMessage: args.DisconnectErrorMessage);
            };
        }

        private void HandleClientDisconnected(
            string eventSource,
            int reason,
            int extendedReason,
            string? detailMessage)
        {
            if (Interlocked.Exchange(ref _disconnectHandled, 1) != 0)
            {
                return;
            }

            _isConnected = false;

            bool unexpected = IsUnexpectedDisconnectReason(reason, extendedReason);
            string detailsMessage = string.Create(
                CultureInfo.InvariantCulture,
                $"{eventSource} sandbox='{_sandbox.SandboxId}' reason={reason} extended={extendedReason} detail='{detailMessage}' unexpected={unexpected}");

            if (unexpected)
            {
                _diagnosticLogger?.Warning("RailEvents", detailsMessage);
            }
            else
            {
                _diagnosticLogger?.Info("RailEvents", detailsMessage);
            }

            CleanupTrackedWindows();
            _onWindowCountChanged(0);

            if (!_loginCompletedTcs.Task.IsCompleted)
            {
                _loginCompletedTcs.TrySetException(
                    new InvalidOperationException(
                        SandvisorLocalizer.Format("RailErr.DisconnectedBeforeLogin", reason)));
            }

            _staDispatcher.Post(Dispose);
            NotifyDisconnectedOnce(reason, extendedReason);
        }

        private void CleanupTrackedWindows()
        {
            _borderManager.ClearProcessRailAutoDiscovery(_sandbox.SandboxId);
            _borderManager.DetachAllForSandbox(_sandbox.SandboxId);
            foreach (nint hwnd in _trackedWindows.ToArray())
            {
                _borderManager.DetachBorder(hwnd);
            }

            _trackedWindows.Clear();
        }

        private void OnLoginCompleted(object? sender, EventArgs e)
        {
            _isConnected = true;
            long loginTs = Stopwatch.GetTimestamp();
            Volatile.Write(ref _loginCompletedTimestamp, loginTs);
            long connectTs = Volatile.Read(ref _connectStartTimestamp);
            double startToConnectMs = connectTs != 0
                ? Stopwatch.GetElapsedTime(_workerStartTimestamp, connectTs).TotalMilliseconds
                : -1;
            double connectToLoginMs = connectTs != 0
                ? Stopwatch.GetElapsedTime(connectTs, loginTs).TotalMilliseconds
                : -1;
            double startToLoginMs = Stopwatch.GetElapsedTime(_workerStartTimestamp, loginTs).TotalMilliseconds;

            _diagnosticLogger?.Info(
                "RailSession",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"LoginCompleted sandbox='{_sandbox.SandboxId}' fullDesktop={IsFullDesktopMode} startToConnectMs={startToConnectMs:F0} connectToLoginMs={connectToLoginMs:F0} startToLoginMs={startToLoginMs:F0}."));

            try
            {
                if (IsFullDesktopMode && !_disposed)
                {
                    _fullDesktopHost?.OnLoginCompleted();
                }

                if (_manualClipboardSyncActive && !_disposed && _client is not null)
                {
                    _clipboardSync?.Dispose();
                    _clipboardSync = new HostToGuestClipboardSync(GetOrResolveRdpClipboard, _staDispatcher, _diagnosticLogger);
                    _clipboardSync.StartInitialSyncWithRetries();
                }

                if (IsFullDesktopMode)
                {
                    RecordFirstWindowVisibleIfNeeded();
                    _onWindowCountChanged(1);
                }
                else
                {
                    _borderManager.ScanProcessRailWindows();
                }
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _diagnosticLogger?.Warning(
                    "RailSession",
                    $"Non-fatal post-login initialization error for sandbox='{_sandbox.SandboxId}'.",
                    ex);
            }
            finally
            {
                _loginCompletedTcs.TrySetResult();
            }
        }

        private IMsRdpClipboard? GetOrResolveRdpClipboard()
        {
            if (_disposed || !_isConnected || _client is null)
            {
                return null;
            }

            if (_rdpClipboard is not null)
            {
                return _rdpClipboard;
            }

            try
            {
                if (MSTSCLibExtensions.TryGetInterface(_client, out IMsRdpClientNonScriptable7? ns7) && ns7 is not null)
                {
                    _rdpClipboard = ns7.Clipboard;
                    return _rdpClipboard;
                }
            }
            catch (Exception ex) when (ex is COMException
                or InvalidOperationException
                or InvalidCastException
                or NotImplementedException
                or NotSupportedException)
            {
                _diagnosticLogger?.Debug(
                    "RailClipboard",
                    $"IMsRdpClientNonScriptable7.Clipboard not yet available ({ex.GetType().Name}): {ex.Message}");
            }

            return null;
        }

        private void NotifyDisconnectedOnce(int disconnectReason, int extendedDisconnectReason)
        {
            if (Interlocked.Exchange(ref _disconnectNotified, 1) == 0)
            {
                _onDisconnected(disconnectReason, extendedDisconnectReason);
            }
        }

        private void ScheduleProcessRailWindowScan()
        {
            _ = Task.Run(async () =>
            {
                int[] delaysMs = [350, 1500];
                for (int i = 0; i < delaysMs.Length; i++)
                {
                    await Task.Delay(delaysMs[i]).ConfigureAwait(false);
                    if (_disposed)
                    {
                        return;
                    }

                    _staDispatcher.Post(() =>
                    {
                        if (!_disposed)
                        {
                            _borderManager.ScanProcessRailWindows();
                        }
                    });
                }
            });
        }

        private void OnRemoteWindowDisplayed(bool displayed, nint hwnd, RemoteWindowDisplayedAttribute attribute)
        {
            if (hwnd == nint.Zero)
            {
                return;
            }

            _diagnosticLogger?.Debug(
                "RailEvents",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"OnRemoteWindowDisplayed sandbox='{_sandbox.SandboxId}' displayed={displayed} hwnd=0x{hwnd:X} attr={attribute}."));

            if (displayed)
            {
                if (attribute == RemoteWindowDisplayedAttribute.remoteAppShellIconDisplayed)
                {
                    _borderManager.MarkShellIconWindow(hwnd);
                    _trackedWindows.Remove(hwnd);
                    return;
                }

                _borderManager.UnmarkShellIconWindow(hwnd);
                if (SandboxBorderManager.IsIgnoredHelperWindow(hwnd))
                {
                    return;
                }

                if (!_trackedWindows.Contains(hwnd))
                {
                    if (_trackedWindows.Count >= MaxTrackedRailWindows)
                    {
                        _trackedWindows.RemoveWhere(static candidate => !SandboxBorderManager.IsWindowHandleValid(candidate));
                    }

                    if (_trackedWindows.Count >= MaxTrackedRailWindows)
                    {
                        nint evictCandidate = nint.Zero;
                        foreach (nint candidate in _trackedWindows)
                        {
                            if (!_borderManager.TryGetOverlayHandle(candidate, out _))
                            {
                                evictCandidate = candidate;
                                break;
                            }
                        }

                        if (evictCandidate != nint.Zero)
                        {
                            _trackedWindows.Remove(evictCandidate);
                            _borderManager.DetachBorder(evictCandidate);
                        }
                        else
                        {
                            return;
                        }
                    }

                    _trackedWindows.Add(hwnd);
                    _borderManager.AttachBorder(hwnd, _sandbox.SandboxId, _sandbox.Name, _sandbox.BorderAccentHex);
                    SchedulePostAttachRefresh(hwnd);
                }
                else
                {
                    _borderManager.RefreshWindow(hwnd);
                }
            }
            else
            {
                _borderManager.UnmarkShellIconWindow(hwnd);
                if (_trackedWindows.Remove(hwnd))
                {
                    _borderManager.DetachBorder(hwnd);
                }
            }
        }

        private void SchedulePostAttachRefresh(nint hwnd)
        {
            // mstscax frequently creates a RAIL HWND hidden or DWM-cloaked and uncloaks/positions it
            // shortly after OnRemoteWindowDisplayed without always firing another WinEvent.
            _ = Task.Run(async () =>
            {
                int[] delaysMs = [150, 500];
                for (int i = 0; i < delaysMs.Length; i++)
                {
                    await Task.Delay(delaysMs[i]).ConfigureAwait(false);
                    if (_disposed)
                    {
                        return;
                    }

                    _staDispatcher.Post(() =>
                    {
                        if (!_disposed && _trackedWindows.Contains(hwnd))
                        {
                            _borderManager.RefreshWindow(hwnd);
                        }
                    });
                }
            });
        }

        private void OnRemoteProgramResultReceived(
            BinaryString? program,
            RemoteProgramResult result,
            bool isExecutable)
        {
            string programText = SanitizeGuestProgramDisplayName(program?.ToString());
            if (result != RemoteProgramResult.remoteAppResultOk)
            {
                long nowTicks = Stopwatch.GetTimestamp();
                long prevTicks = Volatile.Read(ref _lastRemoteProgramErrorTicks);
                if (prevTicks != 0
                    && Stopwatch.GetElapsedTime(prevTicks, nowTicks) < s_remoteProgramErrorCooldown)
                {
                    return;
                }

                if (Interlocked.CompareExchange(ref _lastRemoteProgramErrorTicks, nowTicks, prevTicks) != prevTicks)
                {
                    return;
                }

                _diagnosticLogger?.Error(
                    "RailEvents",
                    $"RemoteProgramResultReceived failed sandbox='{_sandbox.SandboxId}' program='{programText}' result={result} isExecutable={isExecutable}.");
                _onError(SandvisorLocalizer.Format(
                    "RailErr.RemoteAppLaunchFailed",
                    programText,
                    result));
            }
            else
            {
                _diagnosticLogger?.Debug(
                    "RailEvents",
                    $"RemoteProgramResultReceived OK sandbox='{_sandbox.SandboxId}' program='{programText}' isExecutable={isExecutable}.");
            }
        }
    }

    /// <summary>
    /// Isolated Avalonia Full-Desktop window host, instantiated exclusively when
    /// <see cref="RunningSandboxInfo.UseFullDesktopRdp"/> is <see langword="true"/> so headless
    /// RAIL sessions never allocate or touch Avalonia / Skia types.
    /// </summary>
    private sealed class FullDesktopHostAdapter : IFullDesktopHost
    {
        private readonly RunningSandboxInfo _sandbox;
        private readonly DeviceRedirectionSettings _redirection;
        private readonly string _password;
        private readonly RollingDiagnosticLogger? _diagnosticLogger;
        private readonly Action<IMsRdpClient10, bool> _onClientConfigured;
        private readonly Action _onLoginCompleted;
        private readonly Action<Exception> _onError;
        private readonly Action _onWindowClosed;
        private readonly Action _onViewDisconnected;
        private readonly Func<bool> _isSessionActive;

        private Window? _desktopHostWindow;
        private RdpClientView? _rdpView;
        private DispatcherTimer? _desktopResizeDebounceTimer;
        private VirtualDesktopSize? _appliedDesktopSize;
        private uint _appliedDesktopScalePercent;
        private bool _disposed;

        public FullDesktopHostAdapter(
            RunningSandboxInfo sandbox,
            DeviceRedirectionSettings redirection,
            string password,
            RollingDiagnosticLogger? diagnosticLogger,
            Action<IMsRdpClient10, bool> onClientConfigured,
            Action onLoginCompleted,
            Action<Exception> onError,
            Action onWindowClosed,
            Action onViewDisconnected,
            Func<bool> isSessionActive)
        {
            _sandbox = sandbox;
            _redirection = redirection;
            _password = password;
            _diagnosticLogger = diagnosticLogger;
            _onClientConfigured = onClientConfigured;
            _onLoginCompleted = onLoginCompleted;
            _onError = onError;
            _onWindowClosed = onWindowClosed;
            _onViewDisconnected = onViewDisconnected;
            _isSessionActive = isSessionActive;

            _rdpView = new RdpClientView
            {
                DisplayMode = RdpDisplayMode.FitToWindow,
            };
            _rdpView.ClientReady += OnClientReady;
            _rdpView.LoginCompleted += OnViewLoginCompleted;
            _rdpView.Disconnected += OnViewDisconnected;

            _desktopHostWindow = new Window
            {
                Width = 1280,
                Height = 800,
                MinWidth = 840,
                MinHeight = 540,
                WindowStartupLocation = WindowStartupLocation.CenterScreen,
                ShowInTaskbar = true,
                CanResize = true,
                Content = _rdpView,
                Title = $"Sandvisor — {_sandbox.Name}",
            };

            try
            {
                using Stream iconStream = Avalonia.Platform.AssetLoader.Open(new Uri("avares://Sandvisor.App/Assets/sandvisor.ico"));
                _desktopHostWindow.Icon = new WindowIcon(iconStream);
            }
            catch (Exception ex) when (ex is IOException or FileNotFoundException or InvalidOperationException)
            {
                _diagnosticLogger?.Debug("RailSession", $"Failed to load full-desktop window icon: {ex.Message}");
            }

            _desktopHostWindow.Resized += OnDesktopWindowResized;
            _desktopHostWindow.ScalingChanged += OnDesktopWindowScalingChanged;
            _desktopHostWindow.Closed += OnDesktopWindowClosed;
            _desktopHostWindow.Show();
            _diagnosticLogger?.Info("RailSession", $"Opened full-desktop template editor window for sandbox='{_sandbox.SandboxId}'.");
        }

        public void UpdateTitle(string sandboxName)
        {
            if (!_disposed && _desktopHostWindow is not null)
            {
                _desktopHostWindow.Title = $"Sandvisor — {sandboxName}";
            }
        }

        public void OnLoginCompleted()
        {
            if (_disposed || _rdpView is null)
            {
                return;
            }

            // Avoid sending a redundant synchronous DisplayControl mode-set PDU right during
            // OnLoginCompleted when the window size and DPI already match initial Connect()
            // parameters; doing so on a freshly reconnected session can crash guest RdpIdd.dll.
            VirtualDesktopSize currentSize = QueryDesktopWindowSize();
            uint currentScale = QueryFullDesktopWindowScalePercent();
            if (_appliedDesktopSize != currentSize || _appliedDesktopScalePercent != currentScale)
            {
                ScheduleDesktopDisplaySettingsUpdate();
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            StopDesktopDisplayDebounceTimer();

            if (_desktopHostWindow is not null)
            {
                _desktopHostWindow.Resized -= OnDesktopWindowResized;
                _desktopHostWindow.ScalingChanged -= OnDesktopWindowScalingChanged;
                _desktopHostWindow.Closed -= OnDesktopWindowClosed;
            }

            if (_rdpView is not null)
            {
                _rdpView.ClientReady -= OnClientReady;
                _rdpView.LoginCompleted -= OnViewLoginCompleted;
                _rdpView.Disconnected -= OnViewDisconnected;
                try
                {
                    if (_rdpView.IsConnectionActive)
                    {
                        _rdpView.Disconnect();
                    }
                }
                catch (InvalidOperationException ex)
                {
                    _diagnosticLogger?.Debug("RailSession", $"RdpClientView.Disconnect ignored on dispose: {ex.Message}");
                }

                _rdpView.Dispose();
                _rdpView = null;
            }

            _desktopHostWindow?.Close();
            _desktopHostWindow = null;
        }

        private void OnClientReady(object? sender, EventArgs e)
        {
            if (_rdpView is null || _disposed)
            {
                return;
            }

            try
            {
                VirtualDesktopSize desktopSize = QueryDesktopWindowSize();
                uint scalePercent = QueryFullDesktopWindowScalePercent();
                uint deviceScalePercent = ResolveDeviceScaleFactorPercent(scalePercent);

                IMsRdpClient10 client = _rdpView.GetClient<IMsRdpClient10>();
                bool manualClipboardSync = ConfigureClientSettings(
                    client,
                    _sandbox,
                    _redirection,
                    _password,
                    desktopSize,
                    scalePercent,
                    _diagnosticLogger);

                _onClientConfigured(client, manualClipboardSync);
                _appliedDesktopSize = desktopSize;
                _appliedDesktopScalePercent = scalePercent;

                _diagnosticLogger?.Info(
                    "RailSession",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Connecting full-desktop RDP session sandbox='{_sandbox.SandboxId}' port={_sandbox.LocalRdpTunnelPort} desktop={desktopSize.Width}x{desktopSize.Height} scale={scalePercent}% deviceScale={deviceScalePercent}%."));

                _rdpView.ConnectConfigured(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _diagnosticLogger?.Error(
                    "RailSession",
                    $"Full-desktop OnClientReady failed for sandbox='{_sandbox.SandboxId}'.",
                    ex);
                _onError(ex);
            }
        }

        private void OnViewLoginCompleted(object? sender, EventArgs e)
        {
            if (!_disposed)
            {
                _onLoginCompleted();
            }
        }

        private void OnDesktopWindowResized(object? sender, WindowResizedEventArgs e)
        {
            ScheduleDesktopDisplaySettingsUpdate();
        }

        private void OnDesktopWindowScalingChanged(object? sender, EventArgs e)
        {
            ScheduleDesktopDisplaySettingsUpdate();
        }

        private void OnDesktopWindowClosed(object? sender, EventArgs e)
        {
            if (_disposed)
            {
                return;
            }

            StopDesktopDisplayDebounceTimer();
            if (_desktopHostWindow is not null)
            {
                _desktopHostWindow.Resized -= OnDesktopWindowResized;
                _desktopHostWindow.ScalingChanged -= OnDesktopWindowScalingChanged;
                _desktopHostWindow.Closed -= OnDesktopWindowClosed;
                _desktopHostWindow = null;
            }

            _onWindowClosed();
        }

        private void OnViewDisconnected(object? sender, EventArgs e)
        {
            if (!_disposed)
            {
                _onViewDisconnected();
            }
        }

        private VirtualDesktopSize QueryDesktopWindowSize()
        {
            if (_desktopHostWindow is null)
            {
                return new VirtualDesktopSize(1280, 800);
            }

            double scaling = _desktopHostWindow.RenderScaling > 0 ? _desktopHostWindow.RenderScaling : 1.0;
            int pxWidth = (int)Math.Round(_desktopHostWindow.ClientSize.Width * scaling);
            int pxHeight = (int)Math.Round(_desktopHostWindow.ClientSize.Height * scaling);
            if (pxWidth < 640 || pxHeight < 480)
            {
                pxWidth = (int)Math.Round(1280 * scaling);
                pxHeight = (int)Math.Round(800 * scaling);
            }

            return new VirtualDesktopSize(
                Math.Clamp(pxWidth, 640, MaxDesktopDimension) & ~1,
                Math.Clamp(pxHeight, 480, MaxDesktopDimension) & ~1);
        }

        private uint QueryFullDesktopWindowScalePercent()
        {
            if (_desktopHostWindow is not null)
            {
                nint hwnd = _desktopHostWindow.TryGetPlatformHandle()?.Handle ?? nint.Zero;
                if (hwnd != nint.Zero)
                {
                    nint monitor = MonitorFromWindow(hwnd, MonitorDefaultToNearest);
                    if (TryQueryMonitorScaleFactorPercent(monitor, out uint monitorScale))
                    {
                        return monitorScale;
                    }
                }

                if (_desktopHostWindow.RenderScaling > 0)
                {
                    return NormalizeDesktopScaleFactorPercent((uint)Math.Round(_desktopHostWindow.RenderScaling * 100.0));
                }
            }

            return QueryDesktopScaleFactorPercent();
        }

        private void ApplyFullDesktopDisplaySettings()
        {
            if (_rdpView is null)
            {
                return;
            }

            VirtualDesktopSize desktopSize = QueryDesktopWindowSize();
            uint scalePercent = QueryFullDesktopWindowScalePercent();
            if (_appliedDesktopSize == desktopSize && _appliedDesktopScalePercent == scalePercent)
            {
                return;
            }

            uint deviceScalePercent = ResolveDeviceScaleFactorPercent(scalePercent);
            uint physicalWidthMm = ComputePhysicalDimensionMillimeters(desktopSize.Width, scalePercent);
            uint physicalHeightMm = ComputePhysicalDimensionMillimeters(desktopSize.Height, scalePercent);

            if (_rdpView.TryUpdateSessionDisplaySettings(
                (uint)desktopSize.Width,
                (uint)desktopSize.Height,
                physicalWidthMm,
                physicalHeightMm,
                0u,
                scalePercent,
                deviceScalePercent))
            {
                _appliedDesktopSize = desktopSize;
                _appliedDesktopScalePercent = scalePercent;
            }
        }

        private void ScheduleDesktopDisplaySettingsUpdate()
        {
            if (!_isSessionActive() || _disposed || _rdpView is null)
            {
                return;
            }

            if (_desktopResizeDebounceTimer is null)
            {
                _desktopResizeDebounceTimer = new DispatcherTimer
                {
                    Interval = TimeSpan.FromMilliseconds(250),
                };
                _desktopResizeDebounceTimer.Tick += OnDesktopDisplayDebounceTick;
            }

            _desktopResizeDebounceTimer.Stop();
            _desktopResizeDebounceTimer.Start();
        }

        private void OnDesktopDisplayDebounceTick(object? sender, EventArgs e)
        {
            _desktopResizeDebounceTimer?.Stop();
            if (_disposed || !_isSessionActive() || _rdpView is null)
            {
                return;
            }

            try
            {
                ApplyFullDesktopDisplaySettings();
            }
            catch (Exception ex) when (ex is COMException or InvalidOperationException)
            {
                _diagnosticLogger?.Debug("RailSession", $"Debounced TryUpdateSessionDisplaySettings skipped: {ex.Message}");
            }
        }

        private void StopDesktopDisplayDebounceTimer()
        {
            if (_desktopResizeDebounceTimer is null)
            {
                return;
            }

            _desktopResizeDebounceTimer.Stop();
            _desktopResizeDebounceTimer.Tick -= OnDesktopDisplayDebounceTick;
            _desktopResizeDebounceTimer = null;
        }
    }

    /// <summary>
    /// Host-enforced one-way clipboard synchronizer for <see cref="ClipboardMode.HostToGuestOnly"/>.
    /// Pairs with <c>ManualClipboardSyncEnabled = true</c> on <c>mstscax</c> so automatic bidirectional
    /// synchronization is disabled at the RDP client layer: guest-to-host clipboard data is never pulled,
    /// while host clipboard updates are pushed one-way to the guest via
    /// <see cref="IMsRdpClipboard.SyncLocalClipboardToRemoteSession"/> on the STA UI thread.
    /// </summary>
    private sealed partial class HostToGuestClipboardSync : IDisposable
    {
        private const uint WmClipboardUpdate = 0x031D;
        private static readonly nint s_hwndMessage = new(-3);
        private static readonly string s_syncClassName = "SandvisorClipboardSyncClass";
        private static readonly ConcurrentDictionary<nint, HostToGuestClipboardSync> s_instancesByHwnd = new();
        private static readonly int[] s_initialSyncRetryDelaysMs = [250, 750, 1500, 3000];
        private static int s_classRegistered;

        private readonly Func<IMsRdpClipboard?> _clipboardProvider;
        private readonly IRailStaDispatcher _staDispatcher;
        private readonly RollingDiagnosticLogger? _diagnosticLogger;
        private readonly CancellationTokenSource _disposeCts = new();

        private nint _listenerHwnd;
        private int _syncPending;
        private bool _syncInProgress;
        private volatile bool _disposed;

        public HostToGuestClipboardSync(
            Func<IMsRdpClipboard?> clipboardProvider,
            IRailStaDispatcher staDispatcher,
            RollingDiagnosticLogger? diagnosticLogger)
        {
            _clipboardProvider = clipboardProvider;
            _staDispatcher = staDispatcher;
            _diagnosticLogger = diagnosticLogger;

            EnsureClassRegistered();
            _listenerHwnd = CreateWindowExW(
                0,
                s_syncClassName,
                string.Empty,
                0,
                0,
                0,
                0,
                0,
                s_hwndMessage,
                nint.Zero,
                GetModuleHandleW(null),
                nint.Zero);

            if (_listenerHwnd != nint.Zero)
            {
                s_instancesByHwnd[_listenerHwnd] = this;
                _ = AddClipboardFormatListener(_listenerHwnd);
            }
        }

        public void StartInitialSyncWithRetries()
        {
            if (_disposed)
            {
                return;
            }

            if (TrySyncLocalToRemoteOnUiThread())
            {
                return;
            }

            CancellationToken ct = _disposeCts.Token;
            _ = Task.Run(async () =>
            {
                try
                {
                    for (int i = 0; i < s_initialSyncRetryDelaysMs.Length; i++)
                    {
                        await Task.Delay(s_initialSyncRetryDelaysMs[i], ct).ConfigureAwait(false);
                        if (_disposed || ct.IsCancellationRequested)
                        {
                            return;
                        }

                        bool synced = await _staDispatcher.InvokeAsync(TrySyncLocalToRemoteOnUiThread).ConfigureAwait(false);
                        if (synced)
                        {
                            return;
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
            }, CancellationToken.None);
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            try
            {
                _disposeCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            if (_listenerHwnd != nint.Zero)
            {
                s_instancesByHwnd.TryRemove(_listenerHwnd, out _);
                _ = RemoveClipboardFormatListener(_listenerHwnd);
                _ = DestroyWindow(_listenerHwnd);
                _listenerHwnd = nint.Zero;
            }

            _disposeCts.Dispose();
        }

        private void NotifyHostClipboardChanged()
        {
            if (_disposed)
            {
                return;
            }

            // Coalesce burst updates and marshal COM access safely onto the STA thread
            // (never invoke COM methods re-entrantly inside WndProc).
            if (Interlocked.Exchange(ref _syncPending, 1) == 0)
            {
                _staDispatcher.Post(DrainPendingSyncOnUiThread);
            }
        }

        private void DrainPendingSyncOnUiThread()
        {
            if (_disposed)
            {
                return;
            }

            // Reset BEFORE invoking SyncLocalClipboardToRemoteSession so a host clipboard update
            // arriving mid-sync can re-arm _syncPending and schedule a follow-up push.
            Interlocked.Exchange(ref _syncPending, 0);
            _ = TrySyncLocalToRemoteOnUiThread();
        }

        private bool TrySyncLocalToRemoteOnUiThread()
        {
            if (_disposed || _syncInProgress)
            {
                return false;
            }

            _syncInProgress = true;
            try
            {
                IMsRdpClipboard? clipboard = _clipboardProvider();
                if (clipboard is null || !clipboard.CanSyncLocalClipboardToRemoteSession())
                {
                    return false;
                }

                // Strictly one-way host -> guest push; never call SyncRemoteClipboardToLocalSession().
                clipboard.SyncLocalClipboardToRemoteSession();
                return true;
            }
            catch (Exception ex) when (ex is COMException
                or InvalidOperationException
                or InvalidCastException
                or NotImplementedException
                or NotSupportedException)
            {
                _diagnosticLogger?.Debug(
                    "RailClipboard",
                    $"SyncLocalClipboardToRemoteSession skipped while cliprdr channel settles ({ex.GetType().Name}): {ex.Message}");
                return false;
            }
            finally
            {
                _syncInProgress = false;
            }
        }

        private static void EnsureClassRegistered()
        {
            if (Interlocked.Exchange(ref s_classRegistered, 1) != 0)
            {
                return;
            }

            unsafe
            {
                fixed (char* classNamePtr = s_syncClassName)
                {
                    var wc = new WndClassExW
                    {
                        Size = (uint)sizeof(WndClassExW),
                        WndProc = &GuardWndProc,
                        Instance = GetModuleHandleW(null),
                        ClassName = classNamePtr,
                    };
                    RegisterClassExW(in wc);
                }
            }
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
        private static nint GuardWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
        {
            try
            {
                if (msg == WmClipboardUpdate)
                {
                    if (s_instancesByHwnd.TryGetValue(hwnd, out HostToGuestClipboardSync? instance))
                    {
                        instance.NotifyHostClipboardChanged();
                    }

                    return nint.Zero;
                }
            }
            catch
            {
                // Never allow managed exceptions to cross an [UnmanagedCallersOnly] Win32 callback boundary.
            }

            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }

        [StructLayout(LayoutKind.Sequential)]
        private unsafe struct WndClassExW
        {
            public uint Size;
            public uint Style;
            public delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nint> WndProc;
            public int ClassExtra;
            public int WindowExtra;
            public nint Instance;
            public nint Icon;
            public nint Cursor;
            public nint Background;
            public char* MenuName;
            public char* ClassName;
            public nint IconSmall;
        }

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool AddClipboardFormatListener(nint hwnd);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool RemoveClipboardFormatListener(nint hwnd);

        [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial nint CreateWindowExW(
            uint dwExStyle,
            string lpClassName,
            string lpWindowName,
            uint dwStyle,
            int x,
            int y,
            int nWidth,
            int nHeight,
            nint hWndParent,
            nint hMenu,
            nint hInstance,
            nint lpParam);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial ushort RegisterClassExW(in WndClassExW lpwcx);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool DestroyWindow(nint hWnd);

        [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial nint GetModuleHandleW(string? lpModuleName);
    }
}
