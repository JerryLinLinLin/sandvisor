using System.ComponentModel;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using MSTSCLib;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using BinaryString = MsRdpEx.Interop.BinaryString;

namespace Sandvisor.App.Rail;

internal readonly record struct GuestSessionPrimeOptions(
    string PipeName,
    int ParentProcessId);

/// <summary>
/// Pure Win32, zero-Avalonia hidden one-shot RDP session primer
/// (<c>Sandvisor.App.exe --prime-session --pipe &lt;name&gt; --parent-pid &lt;pid&gt;</c>).
/// Establishes an interactive Full-Desktop WTS session inside a freshly booted template
/// maintenance VM via the host loopback-to-HvSocket RDP tunnel, disconnects cleanly right after
/// <c>OnLoginCompleted</c> (leaving Session 1 logged on in <c>WTSDisconnected</c> state for
/// <c>AppXDeploymentServer</c> / WinGet), and exits immediately with zero persistent overhead.
/// </summary>
internal static partial class GuestSessionPrimeHost
{
    internal const string PrimeSessionFlag = "--prime-session";
    internal const string PipeFlag = "--pipe";
    internal const string ParentPidFlag = "--parent-pid";
    internal const string PipeNamePrefix = "Sandvisor.PrimeSession.v1.";

    private const int ExitCodeSuccess = 0;
    private const int ExitCodeFailure = 1;
    private const int ExitCodeUsageError = 2;

    private const int PipeConnectTimeoutMs = 5_000;
    private const int PipeIoTimeoutMs = 10_000;
    private const int MinTimeoutMs = 10_000;
    private const int MaxTimeoutMs = 120_000;
    private const int MinPostLoginSettleMs = 250;
    private const int MaxPostLoginSettleMs = 10_000;
    private const uint DisconnectGuardMs = 2_500u;

    private const int BasePrimeDesktopWidth = 1280;
    private const int BasePrimeDesktopHeight = 800;
    private const int MinPrimeDesktopWidth = 1024;
    private const int MinPrimeDesktopHeight = 768;
    private const int MaxPrimeDesktopDimension = 4096;

    private const uint WmTimer = 0x0113u;
    private const uint WmAppDisconnect = 0x8001u;
    private const uint WmAppQuit = 0x8002u;
    private const nuint TimerIdDeadline = 1u;
    private const nuint TimerIdPostLoginSettle = 2u;
    private const nuint TimerIdDisconnectGuard = 3u;
    private const int ErrorClassAlreadyExists = 1410;
    private const string ControlWindowClassName = "SandvisorPrimeCtrlClass";
    private const string RailWindowClassName = "RAIL_WINDOW";
    private const uint EventObjectCreate = 0x8000u;
    private const uint EventObjectShow = 0x8002u;
    private const uint EventObjectUncloaked = 0x8018u;
    private const uint WineventOutOfContext = 0x0000u;
    private const int GwlExStyle = -20;
    private const long WsExNoActivate = 0x08000000L;
    private const long WsExToolWindow = 0x00000080L;
    private const long WsExAppWindow = 0x00040000L;
    private const int DwmwaCloak = 13;
    private const int SwHide = 0;

    private static readonly nint s_hwndMessage = new(-3);
    private static PrimeControlState? s_activeState;

    public static bool IsPrimeSessionCommandLine(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);

        return args.Count > 0
            && string.Equals(args[0], PrimeSessionFlag, StringComparison.Ordinal);
    }

    internal static bool TryParseCommandLine(IReadOnlyList<string> args, out GuestSessionPrimeOptions options)
    {
        options = default;
        if (args is null || args.Count == 0 || !string.Equals(args[0], PrimeSessionFlag, StringComparison.Ordinal))
        {
            return false;
        }

        string? pipeName = null;
        int? parentPid = null;

        for (int i = 1; i < args.Count; i++)
        {
            string current = args[i];
            if (string.Equals(current, PipeFlag, StringComparison.Ordinal) && i + 1 < args.Count)
            {
                pipeName = args[++i];
            }
            else if (string.Equals(current, ParentPidFlag, StringComparison.Ordinal) && i + 1 < args.Count)
            {
                if (int.TryParse(args[++i], NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPid)
                    && parsedPid > 0)
                {
                    parentPid = parsedPid;
                }
                else
                {
                    return false;
                }
            }
            else
            {
                return false;
            }
        }

        if (!IsValidPrimePipeName(pipeName) || parentPid is not int validParentPid || validParentPid <= 0)
        {
            return false;
        }

        options = new GuestSessionPrimeOptions(pipeName!.Trim(), validParentPid);
        return true;
    }

    internal static bool IsValidPrimePipeName(string? pipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName))
        {
            return false;
        }

        string trimmed = pipeName.Trim();
        if (!trimmed.StartsWith(PipeNamePrefix, StringComparison.Ordinal)
            || trimmed.Length <= PipeNamePrefix.Length
            || trimmed.Length > 128)
        {
            return false;
        }

        for (int i = PipeNamePrefix.Length; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            bool isAllowed = (c >= 'a' && c <= 'z')
                || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9')
                || c is '-' or '_';
            if (!isAllowed)
            {
                return false;
            }
        }

        return true;
    }

    public static int Run(string[] args)
    {
        if (!TryParseCommandLine(args, out GuestSessionPrimeOptions options))
        {
            return ExitCodeUsageError;
        }

        NamedPipeClientStream? pipe = null;
        bool serverVerified = false;
        try
        {
            pipe = new NamedPipeClientStream(
                ".",
                options.PipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);

            using (var connectCts = new CancellationTokenSource(PipeConnectTimeoutMs))
            {
                pipe.ConnectAsync(connectCts.Token).GetAwaiter().GetResult();
            }

            PipeSecurityHelper.VerifyServerPipeIdentity(
                pipe,
                options.PipeName,
                expectedServerProcessId: options.ParentProcessId);
            serverVerified = true;

            GuestSessionPrimeRequest? request;
            using (var readCts = new CancellationTokenSource(PipeIoTimeoutMs))
            {
                request = IpcFraming.ReceiveAsync(
                    pipe,
                    SandvisorIpcJsonContext.Default.GuestSessionPrimeRequest,
                    readCts.Token).AsTask().GetAwaiter().GetResult();
            }

            GuestSessionPrimeResult result;
            if (request is null || request.LocalRdpTunnelPort is < 1 or > 65535)
            {
                result = new GuestSessionPrimeResult(
                    Success: false,
                    ErrorMessage: "Invalid guest session prime request payload.");
            }
            else
            {
                string password = string.IsNullOrEmpty(request.ProtectedPasswordBase64)
                    ? string.Empty
                    : DpapiProtector.UnprotectString(request.ProtectedPasswordBase64);

                result = ExecuteHiddenPrimeOnStaThread(request, password);
            }

            TrySendResult(pipe, result);
            return result.Success ? ExitCodeSuccess : ExitCodeFailure;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (serverVerified && pipe is not null && pipe.IsConnected)
            {
                TrySendResult(
                    pipe,
                    new GuestSessionPrimeResult(
                        Success: false,
                        ErrorMessage: ex.Message));
            }

            return ExitCodeFailure;
        }
        finally
        {
            pipe?.Dispose();
        }
    }

    private static void TrySendResult(NamedPipeClientStream pipe, GuestSessionPrimeResult result)
    {
        try
        {
            using var writeCts = new CancellationTokenSource(PipeIoTimeoutMs);
            IpcFraming.SendAsync(
                pipe,
                result,
                SandvisorIpcJsonContext.Default.GuestSessionPrimeResult,
                writeCts.Token).AsTask().GetAwaiter().GetResult();
            pipe.Flush();
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or JsonException)
        {
        }
    }

    private static unsafe GuestSessionPrimeResult ExecuteHiddenPrimeOnStaThread(
        GuestSessionPrimeRequest request,
        string password)
    {
        int timeoutMs = Math.Clamp(request.TimeoutMs, MinTimeoutMs, MaxTimeoutMs);
        uint postLoginSettleMs = (uint)Math.Clamp(request.PostLoginSettleMs, MinPostLoginSettleMs, MaxPostLoginSettleMs);
        nint ctrlHwnd = nint.Zero;
        nint railCreateShowHook = nint.Zero;
        nint railUncloakHook = nint.Zero;
        NativeHiddenRailHost? host = null;
        RdpClientEventSubscription? subscription = null;
        IMsRdpClient10? client = null;
        var state = new PrimeControlState();

        try
        {
            EnsureControlWindowClassRegistered();
            ctrlHwnd = CreateWindowExW(
                0u,
                ControlWindowClassName,
                string.Empty,
                0u,
                0,
                0,
                0,
                0,
                s_hwndMessage,
                nint.Zero,
                GetModuleHandleW(null),
                nint.Zero);

            if (ctrlHwnd == nint.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create hidden prime control window.");
            }

            state.AttachControlWindow(ctrlHwnd);
            s_activeState = state;

            if (request.UseRailMode)
            {
                uint currentPid = (uint)Environment.ProcessId;
                railCreateShowHook = SetWinEventHook(
                    EventObjectCreate,
                    EventObjectShow,
                    nint.Zero,
                    &RailPrimeWinEventProc,
                    currentPid,
                    0u,
                    WineventOutOfContext);
                railUncloakHook = SetWinEventHook(
                    EventObjectUncloaked,
                    EventObjectUncloaked,
                    nint.Zero,
                    &RailPrimeWinEventProc,
                    currentPid,
                    0u,
                    WineventOutOfContext);
            }

            host = new NativeHiddenRailHost(diagnosticLogger: null, sandboxId: request.SandboxId);
            host.Start();

            client = host.Client
                ?? throw new InvalidOperationException("Native hidden RDP host returned a null IMsRdpClient10 instance.");
            state.AttachClient(client);

            ConfigurePrimeClientSettings(client, request, password);

            subscription = client.Subscribe();
            subscription.LoginCompleted += () =>
            {
                state.MarkLoginCompleted();
                // Cancel the pre-login deadline once logon succeeds so slow boots near the
                // timeout boundary never truncate the post-login settle window.
                _ = KillTimer(ctrlHwnd, TimerIdDeadline);
                if (SetTimer(ctrlHwnd, TimerIdPostLoginSettle, postLoginSettleMs, nint.Zero) == nuint.Zero)
                {
                    _ = PostMessageW(ctrlHwnd, WmAppDisconnect, nuint.Zero, nint.Zero);
                }
            };
            if (request.UseRailMode)
            {
                subscription.RemoteWindowDisplayed += (displayed, hwnd, _) =>
                {
                    if (displayed && hwnd != nint.Zero)
                    {
                        CloakAndHideRailWindow(hwnd);
                    }
                };
            }
            subscription.FullScreenRequested += () =>
            {
                // Intentionally ignored so the hidden container never becomes visible.
            };
            subscription.AuthenticationWarningDisplayed += () =>
            {
                state.RecordFailure("Unexpected RDP authentication warning displayed during headless session prime.");
                _ = PostMessageW(ctrlHwnd, WmAppDisconnect, nuint.Zero, nint.Zero);
            };
            subscription.FatalError += code =>
            {
                state.RecordFailure(string.Create(CultureInfo.InvariantCulture, $"RDP fatal error {code}."));
                _ = PostMessageW(ctrlHwnd, WmAppQuit, nuint.Zero, nint.Zero);
            };
            subscription.LogonError += code =>
            {
                // Ignore informational Winlogon progress codes (-2 = SESSION_CONTINUE, -6 = RECONNECT_SHOWN, 0).
                if (code is -2 or -6 or 0)
                {
                    return;
                }

                state.RecordFailure(string.Create(CultureInfo.InvariantCulture, $"RDP logon failed with code {code}."));
                _ = PostMessageW(ctrlHwnd, WmAppQuit, nuint.Zero, nint.Zero);
            };
            subscription.Disconnected += reason =>
            {
                state.RecordDisconnected(reason, RailSessionManager.TryReadExtendedDisconnectReason(client));
                _ = PostMessageW(ctrlHwnd, WmAppQuit, nuint.Zero, nint.Zero);
            };
            subscription.DisconnectedWithDetails += (_, args) =>
            {
                state.RecordDisconnected(
                    args.DisconnectReason,
                    args.ExtendedDisconnectReason ?? RailSessionManager.TryReadExtendedDisconnectReason(client));
                _ = PostMessageW(ctrlHwnd, WmAppQuit, nuint.Zero, nint.Zero);
            };

            if (SetTimer(ctrlHwnd, TimerIdDeadline, (uint)timeoutMs, nint.Zero) == nuint.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to arm prime deadline timer.");
            }

            client.Connect();

            while (GetMessageW(out Win32Msg msg, nint.Zero, 0u, 0u) > 0)
            {
                _ = TranslateMessage(in msg);
                _ = DispatchMessageW(in msg);
            }

            if (state.LoginCompleted)
            {
                return new GuestSessionPrimeResult(
                    Success: true,
                    DisconnectReason: state.DisconnectReason,
                    ExtendedDisconnectReason: state.ExtendedDisconnectReason);
            }

            string failureMessage = !string.IsNullOrWhiteSpace(state.ErrorMessage)
                ? state.ErrorMessage
                : (state.DisconnectReason is int reason
                    ? string.Create(CultureInfo.InvariantCulture, $"Disconnected before RDP logon completed (reason={reason}).")
                    : "Guest RDP logon did not complete before the session prime exited.");

            return new GuestSessionPrimeResult(
                Success: false,
                DisconnectReason: state.DisconnectReason,
                ExtendedDisconnectReason: state.ExtendedDisconnectReason,
                ErrorMessage: failureMessage);
        }
        finally
        {
            if (ctrlHwnd != nint.Zero)
            {
                _ = KillTimer(ctrlHwnd, TimerIdDeadline);
                _ = KillTimer(ctrlHwnd, TimerIdPostLoginSettle);
                _ = KillTimer(ctrlHwnd, TimerIdDisconnectGuard);
            }

            if (client is not null)
            {
                try
                {
                    if (client.Connected != 0)
                    {
                        client.Disconnect();
                    }
                }
                catch (Exception ex) when (ex is COMException or InvalidOperationException)
                {
                }
            }

            subscription?.Dispose();
            host?.Dispose();

            if (railUncloakHook != nint.Zero)
            {
                _ = UnhookWinEvent(railUncloakHook);
            }

            if (railCreateShowHook != nint.Zero)
            {
                _ = UnhookWinEvent(railCreateShowHook);
            }

            if (ctrlHwnd != nint.Zero && IsWindow(ctrlHwnd))
            {
                _ = DestroyWindow(ctrlHwnd);
            }

            s_activeState = null;
        }
    }

    private static void ConfigurePrimeClientSettings(
        IMsRdpClient10 client,
        GuestSessionPrimeRequest request,
        string password)
    {
        uint scalePercent = RailSessionManager.QueryDesktopScaleFactorPercent();
        uint deviceScalePercent = RailSessionManager.ResolveDeviceScaleFactorPercent(scalePercent);
        int desktopWidth;
        int desktopHeight;
        if (request.UseRailMode)
        {
            VirtualDesktopSize virtualDesktop = RailSessionManager.QueryVirtualDesktopSize();
            desktopWidth = virtualDesktop.Width;
            desktopHeight = virtualDesktop.Height;
        }
        else
        {
            double scaleFactor = scalePercent / 100.0;
            desktopWidth = Math.Clamp((int)Math.Round(BasePrimeDesktopWidth * scaleFactor), MinPrimeDesktopWidth, MaxPrimeDesktopDimension) & ~1;
            desktopHeight = Math.Clamp((int)Math.Round(BasePrimeDesktopHeight * scaleFactor), MinPrimeDesktopHeight, MaxPrimeDesktopDimension) & ~1;
        }

        client.Server = new BinaryString("127.0.0.1");
        client.UserName = new BinaryString(string.IsNullOrWhiteSpace(request.GuestUsername)
            ? SandvisorConstants.DefaultGuestUsername
            : request.GuestUsername.Trim());
        client.DesktopWidth = desktopWidth;
        client.DesktopHeight = desktopHeight;
        client.FullScreen = false;

        IMsRdpClientAdvancedSettings8 adv = client.AdvancedSettings9;
        adv.RDPPort = request.LocalRdpTunnelPort;
        adv.EnableCredSspSupport = true;
        adv.AuthenticationLevel = 0;
        adv.SmartSizing = false;
        adv.RedirectClipboard = false;
        adv.AudioRedirectionMode = 2u; // Do not play audio
        adv.AudioCaptureRedirectionMode = false;
        adv.RedirectPrinters = false;
        adv.RedirectPorts = false;
        adv.RedirectDrives = false;
        adv.RedirectSmartCards = false;
        adv.RedirectDevices = false;
        adv.RedirectPOSDevices = false;
        adv.Compress = 1;
        adv.BitmapPeristence = request.UseRailMode ? 1 : 0;
        adv.EnableAutoReconnect = false;
        adv.MaxReconnectAttempts = 0;
        adv.DisplayConnectionBar = false;
        adv.ContainerHandledFullScreen = 1;

        client.SecuredSettings3.KeyboardHookMode = 0;

        if (MSTSCLibExtensions.TryGetInterface(client, out IMsRdpClientNonScriptable5? nonScriptable5) && nonScriptable5 is not null)
        {
            nonScriptable5.UseMultimon = request.UseRailMode;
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

        if (!MSTSCLibExtensions.TryGetInterface(client, out IMsRdpExtendedSettings? extended) || extended is null)
        {
            throw new InvalidOperationException(
                "IMsRdpExtendedSettings is unavailable on mstscax; refusing to connect because RDP Server Redirection PDU processing cannot be disabled.");
        }

        NativeHiddenRailHost.DisableServerRedirectionPduProcessingFailClosed(extended);
        // Match RailSessionHost graphics and DPI properties so the subsequent user reconnect
        // attaches cleanly without forcing a framebuffer/DPI mode switch.
        extended.SetProperty(new BinaryString("DesktopScaleFactor"), scalePercent);
        extended.SetProperty(new BinaryString("DeviceScaleFactor"), deviceScalePercent);
        extended.SetProperty(new BinaryString("EnableHardwareMode"), true);
        extended.SetProperty(new BinaryString("EnableLocationRedirection"), false);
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
            // Best-effort mouse-warp guard during transient headless session priming.
        }

        // Full-Desktop mode initializes explorer.exe (for template provisioning & Software Store),
        // while RAIL mode initializes rdpinit.exe (for Warm Standby seamless application launches).
        client.RemoteProgram3.RemoteProgramMode = request.UseRailMode;
    }

    private static unsafe void CloakAndHideRailWindow(nint hwnd)
    {
        if (hwnd == nint.Zero || !IsWindow(hwnd))
        {
            return;
        }

        _ = GetWindowThreadProcessId(hwnd, out uint ownerPid);
        if (ownerPid != (uint)Environment.ProcessId)
        {
            return;
        }

        char* classBuf = stackalloc char[64];
        int len = GetClassNameW(hwnd, classBuf, 64);
        if (len <= 0)
        {
            return;
        }

        ReadOnlySpan<char> className = new(classBuf, len);
        if (!className.Equals(RailWindowClassName.AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        nint currentExStyle = GetWindowLongPtrW(hwnd, GwlExStyle);
        long desiredExStyle = (currentExStyle.ToInt64() | WsExNoActivate | WsExToolWindow) & ~WsExAppWindow;
        if (desiredExStyle != currentExStyle.ToInt64())
        {
            _ = SetWindowLongPtrW(hwnd, GwlExStyle, new nint(desiredExStyle));
        }

        int cloak = 1;
        _ = DwmSetWindowAttribute(hwnd, DwmwaCloak, in cloak, sizeof(int));
        _ = ShowWindow(hwnd, SwHide);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void RailPrimeWinEventProc(
        nint hWinEventHook,
        uint eventType,
        nint hwnd,
        int idObject,
        int idChild,
        uint idEventThread,
        uint dwmsEventTime)
    {
        try
        {
            if (idObject == 0 && idChild == 0 && hwnd != nint.Zero)
            {
                CloakAndHideRailWindow(hwnd);
            }
        }
        catch
        {
            // Never let managed exceptions escape across unmanaged Win32 callback boundaries.
        }
    }

    private static unsafe void EnsureControlWindowClassRegistered()
    {
        fixed (char* classNamePtr = ControlWindowClassName)
        {
            var wc = new WndClassExW
            {
                Size = (uint)sizeof(WndClassExW),
                WndProc = &ControlWndProc,
                Instance = GetModuleHandleW(null),
                ClassName = classNamePtr,
            };

            ushort atom = RegisterClassExW(in wc);
            if (atom == 0)
            {
                int err = Marshal.GetLastWin32Error();
                if (err != ErrorClassAlreadyExists)
                {
                    throw new Win32Exception(err, "Failed to register SandvisorPrimeCtrlClass.");
                }
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint ControlWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        try
        {
            PrimeControlState? state = s_activeState;
            if (state is not null)
            {
                if (msg == WmTimer)
                {
                    if (wParam == TimerIdDeadline)
                    {
                        _ = KillTimer(hwnd, TimerIdDeadline);
                        if (!state.LoginCompleted)
                        {
                            state.RecordFailure("Timed out waiting for guest interactive logon completion.");
                        }

                        state.PerformDisconnect();
                        return nint.Zero;
                    }

                    if (wParam == TimerIdPostLoginSettle)
                    {
                        _ = KillTimer(hwnd, TimerIdPostLoginSettle);
                        state.PerformDisconnect();
                        return nint.Zero;
                    }

                    if (wParam == TimerIdDisconnectGuard)
                    {
                        _ = KillTimer(hwnd, TimerIdDisconnectGuard);
                        state.RequestQuit();
                        return nint.Zero;
                    }
                }
                else if (msg == WmAppDisconnect)
                {
                    state.PerformDisconnect();
                    return nint.Zero;
                }
                else if (msg == WmAppQuit)
                {
                    state.RequestQuit();
                    return nint.Zero;
                }
            }
        }
        catch
        {
            // Never let managed exceptions escape across unmanaged Win32 callback boundaries.
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    private sealed class PrimeControlState
    {
        private nint _ctrlHwnd;
        private IMsRdpClient10? _client;
        private int _loginCompleted;
        private int _disconnectStarted;
        private int _quitPosted;

        public bool LoginCompleted => Volatile.Read(ref _loginCompleted) != 0;

        public int? DisconnectReason { get; private set; }

        public int? ExtendedDisconnectReason { get; private set; }

        public string? ErrorMessage { get; private set; }

        public void AttachControlWindow(nint ctrlHwnd)
        {
            _ctrlHwnd = ctrlHwnd;
        }

        public void AttachClient(IMsRdpClient10 client)
        {
            _client = client;
        }

        public void MarkLoginCompleted()
        {
            Volatile.Write(ref _loginCompleted, 1);
        }

        public void RecordFailure(string message)
        {
            if (string.IsNullOrWhiteSpace(ErrorMessage) && !string.IsNullOrWhiteSpace(message))
            {
                ErrorMessage = message;
            }
        }

        public void RecordDisconnected(int reason, int extendedReason)
        {
            DisconnectReason = reason;
            ExtendedDisconnectReason = extendedReason;
        }

        public void PerformDisconnect()
        {
            if (Interlocked.Exchange(ref _disconnectStarted, 1) != 0)
            {
                return;
            }

            IMsRdpClient10? client = _client;
            if (client is null)
            {
                RequestQuit();
                return;
            }

            try
            {
                if (client.Connected == 0)
                {
                    RequestQuit();
                    return;
                }

                client.Disconnect();
                if (_ctrlHwnd == nint.Zero
                    || SetTimer(_ctrlHwnd, TimerIdDisconnectGuard, DisconnectGuardMs, nint.Zero) == nuint.Zero)
                {
                    RequestQuit();
                }
            }
            catch (Exception ex) when (ex is COMException or InvalidOperationException)
            {
                RequestQuit();
            }
        }

        public void RequestQuit()
        {
            if (Interlocked.Exchange(ref _quitPosted, 1) == 0)
            {
                PostQuitMessage(0);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Msg
    {
        public nint Hwnd;
        public uint Message;
        public nuint WParam;
        public nint LParam;
        public uint Time;
        public Win32Point Pt;
        public uint LPrivate;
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

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial ushort RegisterClassExW(in WndClassExW lpwcx);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nuint SetTimer(nint hWnd, nuint nIDEvent, uint uElapse, nint lpTimerFunc);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool KillTimer(nint hWnd, nuint uIDEvent);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PostMessageW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetMessageW(out Win32Msg lpMsg, nint hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TranslateMessage(in Win32Msg lpMsg);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DispatchMessageW(in Win32Msg lpMsg);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void PostQuitMessage(int nExitCode);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetModuleHandleW(string? lpModuleName);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial nint SetWinEventHook(
        uint eventMin,
        uint eventMax,
        nint hmodWinEventProc,
        delegate* unmanaged[Stdcall]<nint, uint, nint, int, int, uint, uint, void> pfnWinEventProc,
        uint idProcess,
        uint idThread,
        uint dwFlags);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnhookWinEvent(nint hWinEventHook);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int GetClassNameW(nint hWnd, char* lpClassName, int nMaxCount);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetWindowLongPtrW(nint hWnd, int nIndex);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint SetWindowLongPtrW(nint hWnd, int nIndex, nint dwNewLong);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShowWindow(nint hWnd, int nCmdShow);

    [LibraryImport("dwmapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DwmSetWindowAttribute(
        nint hwnd,
        int dwAttribute,
        in int pvAttribute,
        int cbAttribute);
}
