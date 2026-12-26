using System.ComponentModel;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using MSTSCLib;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using BinaryString = MsRdpEx.Interop.BinaryString;

namespace Sandvisor.App.Rail;

internal readonly record struct GuestSessionPrimeOptions(
    string PipeName,
    int ParentProcessId,
    bool IsWorker = false);

/// <summary>
/// Pure Win32, zero-Avalonia hidden one-shot RDP session primer
/// (<c>Sandvisor.App.exe --prime-session --pipe &lt;name&gt; --parent-pid &lt;pid&gt;</c> and
/// its hidden-desktop child <c>--prime-session-worker</c>).
/// The coordinator creates a private Win32 desktop on <c>WinSta0</c> without switching to it,
/// spawns the worker suspended onto that desktop inside a nested kill-on-close Job Object, lets
/// <c>Sandvisor.Service</c> independently verify and authorize ONLY the worker PID on the
/// <c>K_vm</c>-authenticated loopback RDP tunnel, forwards <c>winsta0\default</c> display/DPI
/// geometry, and destroys the hidden desktop once the worker disconnects cleanly.
/// </summary>
internal static partial class GuestSessionPrimeHost
{
    private sealed class SafeDesktopHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeDesktopHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle()
        {
            return CloseDesktop(handle);
        }
    }

    private sealed class OwnedProcessWaitHandle : WaitHandle
    {
        public OwnedProcessWaitHandle(SafeWaitHandle ownedDuplicatedHandle)
        {
            SafeWaitHandle = ownedDuplicatedHandle;
        }
    }

    internal const string PrimeSessionFlag = "--prime-session";
    internal const string PrimeSessionWorkerFlag = "--prime-session-worker";
    internal const string PipeFlag = "--pipe";
    internal const string ParentPidFlag = "--parent-pid";
    internal const string PipeNamePrefix = "Sandvisor.PrimeSession.v1.";
    internal const string WorkerPipeNamePrefix = "Sandvisor.PrimeSessionWorker.v1.";

    private const string HiddenDesktopNamePrefix = "SandvisorPrime_";
    private const int ExitCodeSuccess = 0;
    private const int ExitCodeFailure = 1;
    private const int ExitCodeUsageError = 2;

    private const int PipeConnectTimeoutMs = 5_000;
    private const int WorkerPipeConnectTimeoutMs = 10_000;
    private const int PipeIoTimeoutMs = 10_000;
    private const int WorkerResultHeadroomMs = 10_000;
    private const uint WorkerGracefulExitWaitMs = 2_000u;
    private const uint WorkerReapWaitMs = 500u;

    private const int MinTimeoutMs = 10_000;
    private const int MaxTimeoutMs = 120_000;
    private const int MinPostLoginSettleMs = 250;
    private const int MaxPostLoginSettleMs = 10_000;
    private const int MinRailReadyDisconnectDelayMs = 150;
    private const int MaxRailReadyDisconnectDelayMs = 5_000;
    private const uint DisconnectGuardMs = 5_000u;

    private const int BasePrimeDesktopWidth = 1280;
    private const int BasePrimeDesktopHeight = 800;
    private const int MinPrimeDesktopWidth = 1024;
    private const int MinPrimeDesktopHeight = 768;
    private const int MaxPrimeDesktopDimension = 4096;

    private const uint CreateSuspended = 0x00000004u;
    private const uint CreateNoWindow = 0x08000000u;
    private const uint StartfUseShowWindow = 0x00000001u;
    private const ushort SwHideUShort = 0;
    private const uint SynchronizeAccess = 0x00100000u;

    // Deliberately omits DESKTOP_SWITCHDESKTOP (0x0100) so the primer handle can never switch
    // the interactive user's active screen to the hidden priming desktop.
    private const uint HiddenDesktopAccess =
        0x0001u // DESKTOP_READOBJECTS
        | 0x0002u // DESKTOP_CREATEWINDOW
        | 0x0004u // DESKTOP_CREATEMENU
        | 0x0008u // DESKTOP_HOOKCONTROL
        | 0x0040u // DESKTOP_ENUMERATE
        | 0x0080u // DESKTOP_WRITEOBJECTS
        | 0x000F0000u; // STANDARD_RIGHTS_REQUIRED

    private const uint WmTimer = 0x0113u;
    private const uint WmAppDisconnect = 0x8001u;
    private const uint WmAppQuit = 0x8002u;
    private const uint WmAppRailReady = 0x8003u;
    private const nuint TimerIdDeadline = 1u;
    private const nuint TimerIdPostLoginSettle = 2u;
    private const nuint TimerIdDisconnectGuard = 3u;
    private const nuint TimerIdRailReadyDisconnect = 4u;
    private const int ErrorClassAlreadyExists = 1410;
    private const string ControlWindowClassName = "SandvisorPrimeCtrlClass";
    private const string RailWindowClassName = "RAIL_WINDOW";
    private const string RailTrayIconClassName = "RAIL_TRAYICON";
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
            && (string.Equals(args[0], PrimeSessionFlag, StringComparison.Ordinal)
                || string.Equals(args[0], PrimeSessionWorkerFlag, StringComparison.Ordinal));
    }

    internal static bool TryParseCommandLine(IReadOnlyList<string> args, out GuestSessionPrimeOptions options)
    {
        options = default;
        if (args is null || args.Count == 0)
        {
            return false;
        }

        bool isWorker;
        if (string.Equals(args[0], PrimeSessionFlag, StringComparison.Ordinal))
        {
            isWorker = false;
        }
        else if (string.Equals(args[0], PrimeSessionWorkerFlag, StringComparison.Ordinal))
        {
            isWorker = true;
        }
        else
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

        bool validPipe = isWorker
            ? IsValidWorkerPrimePipeName(pipeName)
            : IsValidPrimePipeName(pipeName);
        if (!validPipe || parentPid is not int validParentPid || validParentPid <= 0)
        {
            return false;
        }

        options = new GuestSessionPrimeOptions(pipeName!.Trim(), validParentPid, isWorker);
        return true;
    }

    internal static bool IsValidPrimePipeName(string? pipeName) =>
        IsValidPrefixedPipeName(pipeName, PipeNamePrefix);

    internal static bool IsValidWorkerPrimePipeName(string? pipeName) =>
        IsValidPrefixedPipeName(pipeName, WorkerPipeNamePrefix);

    private static bool IsValidPrefixedPipeName(string? pipeName, string expectedPrefix)
    {
        if (string.IsNullOrWhiteSpace(pipeName))
        {
            return false;
        }

        string trimmed = pipeName.Trim();
        if (!trimmed.StartsWith(expectedPrefix, StringComparison.Ordinal)
            || trimmed.Length <= expectedPrefix.Length
            || trimmed.Length > 128)
        {
            return false;
        }

        for (int i = expectedPrefix.Length; i < trimmed.Length; i++)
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

        return options.IsWorker
            ? RunWorker(options)
            : RunCoordinatorAsync(options).GetAwaiter().GetResult();
    }

    private static async Task<int> RunCoordinatorAsync(GuestSessionPrimeOptions options)
    {
        // Capture real interactive desktop geometry & DPI on winsta0\default before spawning
        // the hidden-desktop worker so resolution and scaling match RailSessionHost cleanly.
        VirtualDesktopSize hostVirtualDesktop = RailSessionManager.QueryVirtualDesktopSize();
        uint hostScalePercent = RailSessionManager.QueryDesktopScaleFactorPercent();

        NamedPipeClientStream? servicePipe = null;
        bool serverVerified = false;
        bool bootstrapSent = false;

        try
        {
            servicePipe = new NamedPipeClientStream(
                ".",
                options.PipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);

            using (var connectCts = new CancellationTokenSource(PipeConnectTimeoutMs))
            {
                await servicePipe.ConnectAsync(connectCts.Token).ConfigureAwait(false);
            }

            PipeSecurityHelper.VerifyServerPipeIdentity(
                servicePipe,
                options.PipeName,
                expectedServerProcessId: options.ParentProcessId);
            serverVerified = true;

            GuestSessionPrimeResult result = await RunHiddenDesktopWorkerSessionAsync(
                servicePipe,
                hostVirtualDesktop,
                hostScalePercent,
                onBootstrapSent: () => bootstrapSent = true).ConfigureAwait(false);

            TrySendResult(servicePipe, result);
            return result.Success ? ExitCodeSuccess : ExitCodeFailure;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (serverVerified && servicePipe is not null && servicePipe.IsConnected)
            {
                if (!bootstrapSent)
                {
                    TrySendBootstrap(
                        servicePipe,
                        new GuestSessionPrimeBootstrap(
                            WorkerProcessId: 0,
                            WorkerCreationTimeUtcTicks: 0,
                            ErrorMessage: ex.Message));
                }
                else
                {
                    TrySendResult(
                        servicePipe,
                        new GuestSessionPrimeResult(
                            Success: false,
                            ErrorMessage: ex.Message));
                }
            }

            return ExitCodeFailure;
        }
        finally
        {
            servicePipe?.Dispose();
        }
    }

    private static async Task<GuestSessionPrimeResult> RunHiddenDesktopWorkerSessionAsync(
        NamedPipeClientStream servicePipe,
        VirtualDesktopSize hostVirtualDesktop,
        uint hostScalePercent,
        Action onBootstrapSent)
    {
        string exePath = Environment.ProcessPath
            ?? throw new InvalidOperationException("Unable to resolve Sandvisor.App.exe path for hidden-desktop prime worker.");
        string workingDirectory = Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory;

        Span<byte> desktopEntropy = stackalloc byte[8];
        RandomNumberGenerator.Fill(desktopEntropy);
        string hiddenDesktopName = $"{HiddenDesktopNamePrefix}{Convert.ToHexStringLower(desktopEntropy)}";
        string desktopFullName = $@"winsta0\{hiddenDesktopName}";

        Span<byte> workerPipeEntropy = stackalloc byte[16];
        RandomNumberGenerator.Fill(workerPipeEntropy);
        string workerPipeName = $"{WorkerPipeNamePrefix}{Convert.ToHexStringLower(workerPipeEntropy)}";

        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());

        SafeDesktopHandle? hiddenDesktop = null;
        NamedPipeServerStream? workerPipe = null;
        ProcessTreeJobTracker? workerJob = null;
        SafeKernelHandle? workerProcessHandle = null;
        SafeKernelHandle? workerThreadHandle = null;
        bool workerResultReceived = false;

        try
        {
            hiddenDesktop = CreateDesktopW(
                hiddenDesktopName,
                nint.Zero,
                nint.Zero,
                0u,
                HiddenDesktopAccess,
                nint.Zero);
            if (hiddenDesktop.IsInvalid)
            {
                int deskErr = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    deskErr,
                    $"CreateDesktopW('{hiddenDesktopName}') failed with Win32 error {deskErr}.");
            }

            workerPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
                workerPipeName,
                allowedUserSid: currentUserSid,
                maxNumberOfServerInstances: 1,
                firstPipeInstance: true);

            workerJob = new ProcessTreeJobTracker(killOnClose: true);

            string workerCommandLine = string.Create(
                CultureInfo.InvariantCulture,
                $"\"{exePath}\" {PrimeSessionWorkerFlag} {PipeFlag} {workerPipeName} {ParentPidFlag} {Environment.ProcessId}");

            (workerProcessHandle, workerThreadHandle, int workerPid) = SpawnSuspendedWorkerOnDesktop(
                exePath,
                workerCommandLine,
                workingDirectory,
                desktopFullName);

            workerJob.AssignProcessHandle(workerProcessHandle);

            long workerCreationTicks = TryReadProcessCreationTimeTicks(workerProcessHandle);
            if (workerCreationTicks <= 0)
            {
                throw new InvalidOperationException(
                    $"Unable to read creation timestamp for hidden-desktop prime worker PID {workerPid}.");
            }

            using (var bootstrapWriteCts = new CancellationTokenSource(PipeIoTimeoutMs))
            {
                await IpcFraming.SendAsync(
                    servicePipe,
                    new GuestSessionPrimeBootstrap(workerPid, workerCreationTicks),
                    SandvisorIpcJsonContext.Default.GuestSessionPrimeBootstrap,
                    bootstrapWriteCts.Token).ConfigureAwait(false);
                await servicePipe.FlushAsync(bootstrapWriteCts.Token).ConfigureAwait(false);
            }

            onBootstrapSent();

            GuestSessionPrimeRequest? request;
            using (var readCts = new CancellationTokenSource(PipeIoTimeoutMs))
            {
                request = await IpcFraming.ReceiveAsync(
                    servicePipe,
                    SandvisorIpcJsonContext.Default.GuestSessionPrimeRequest,
                    readCts.Token).ConfigureAwait(false);
            }

            if (request is null || request.LocalRdpTunnelPort is < 1 or > 65535)
            {
                return new GuestSessionPrimeResult(
                    Success: false,
                    ErrorMessage: "Invalid guest session prime request payload.");
            }

            GuestSessionPrimeRequest workerRequest = BuildWorkerPrimeRequest(
                request,
                hostVirtualDesktop,
                hostScalePercent);

            if (ResumeThread(workerThreadHandle) == uint.MaxValue)
            {
                int resumeErr = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    resumeErr,
                    $"ResumeThread failed for hidden-desktop prime worker PID {workerPid} (Win32 error {resumeErr}).");
            }

            workerThreadHandle.Dispose();
            workerThreadHandle = null;

            await WaitForVerifiedWorkerPipeClientAsync(
                workerPipe,
                currentUserSid,
                workerPid,
                workerCreationTicks,
                workerProcessHandle).ConfigureAwait(false);

            int clampedTimeoutMs = Math.Clamp(workerRequest.TimeoutMs, MinTimeoutMs, MaxTimeoutMs);
            int clampedSettleMs = Math.Clamp(workerRequest.PostLoginSettleMs, MinPostLoginSettleMs, MaxPostLoginSettleMs);
            using var workerIoCts = new CancellationTokenSource(
                TimeSpan.FromMilliseconds(clampedTimeoutMs + clampedSettleMs + WorkerResultHeadroomMs));

            await IpcFraming.SendAsync(
                workerPipe,
                workerRequest,
                SandvisorIpcJsonContext.Default.GuestSessionPrimeRequest,
                workerIoCts.Token).ConfigureAwait(false);
            await workerPipe.FlushAsync(workerIoCts.Token).ConfigureAwait(false);

            GuestSessionPrimeResult? workerResult = await IpcFraming.ReceiveAsync(
                workerPipe,
                SandvisorIpcJsonContext.Default.GuestSessionPrimeResult,
                workerIoCts.Token).ConfigureAwait(false);

            workerResultReceived = workerResult is not null;
            return workerResult ?? new GuestSessionPrimeResult(
                Success: false,
                ErrorMessage: "Hidden-desktop prime worker closed the control pipe without returning a result.");
        }
        finally
        {
            if (workerThreadHandle is not null)
            {
                if (workerProcessHandle is not null && !workerProcessHandle.IsInvalid && !workerProcessHandle.IsClosed)
                {
                    _ = TerminateProcess(workerProcessHandle, 1u);
                }

                workerThreadHandle.Dispose();
            }

            workerPipe?.Dispose();

            if (workerResultReceived
                && workerProcessHandle is not null
                && !workerProcessHandle.IsInvalid
                && !workerProcessHandle.IsClosed)
            {
                _ = WaitForSingleObject(workerProcessHandle, WorkerGracefulExitWaitMs);
            }

            workerJob?.Dispose();

            if (workerProcessHandle is not null && !workerProcessHandle.IsInvalid && !workerProcessHandle.IsClosed)
            {
                _ = WaitForSingleObject(workerProcessHandle, WorkerReapWaitMs);
                workerProcessHandle.Dispose();
            }

            hiddenDesktop?.Dispose();
        }
    }

    internal static GuestSessionPrimeRequest BuildWorkerPrimeRequest(
        GuestSessionPrimeRequest request,
        VirtualDesktopSize hostVirtualDesktop,
        uint hostScalePercent)
    {
        ArgumentNullException.ThrowIfNull(request);

        uint scalePercent = request.DesktopScalePercent is > 0
            ? RailSessionManager.NormalizeDesktopScaleFactorPercent(request.DesktopScalePercent.Value)
            : RailSessionManager.NormalizeDesktopScaleFactorPercent(hostScalePercent);
        uint deviceScalePercent = request.DeviceScalePercent is 100u or 140u or 180u
            ? request.DeviceScalePercent.Value
            : RailSessionManager.ResolveDeviceScaleFactorPercent(scalePercent);

        int desktopWidth;
        int desktopHeight;
        if (request.DesktopWidth is > 0 && request.DesktopHeight is > 0)
        {
            VirtualDesktopSize normalized = RailSessionManager.NormalizeVirtualDesktopSize(
                request.DesktopWidth.Value,
                request.DesktopHeight.Value);
            desktopWidth = normalized.Width;
            desktopHeight = normalized.Height;
        }
        else if (request.UseRailMode)
        {
            VirtualDesktopSize normalized = RailSessionManager.NormalizeVirtualDesktopSize(
                hostVirtualDesktop.Width,
                hostVirtualDesktop.Height);
            desktopWidth = normalized.Width;
            desktopHeight = normalized.Height;
        }
        else
        {
            double scaleFactor = scalePercent / 100.0;
            desktopWidth = Math.Clamp((int)Math.Round(BasePrimeDesktopWidth * scaleFactor), MinPrimeDesktopWidth, MaxPrimeDesktopDimension) & ~1;
            desktopHeight = Math.Clamp((int)Math.Round(BasePrimeDesktopHeight * scaleFactor), MinPrimeDesktopHeight, MaxPrimeDesktopDimension) & ~1;
        }

        return request with
        {
            DesktopWidth = desktopWidth,
            DesktopHeight = desktopHeight,
            DesktopScalePercent = scalePercent,
            DeviceScalePercent = deviceScalePercent,
        };
    }

    private static int RunWorker(GuestSessionPrimeOptions options)
    {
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

            PipeSecurityHelper.VerifyServerPipeOwnedByCurrentUser(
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

    private static void TrySendBootstrap(NamedPipeClientStream pipe, GuestSessionPrimeBootstrap bootstrap)
    {
        try
        {
            using var writeCts = new CancellationTokenSource(PipeIoTimeoutMs);
            IpcFraming.SendAsync(
                pipe,
                bootstrap,
                SandvisorIpcJsonContext.Default.GuestSessionPrimeBootstrap,
                writeCts.Token).AsTask().GetAwaiter().GetResult();
            pipe.Flush();
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or JsonException)
        {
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

    private static unsafe (SafeKernelHandle ProcessHandle, SafeKernelHandle ThreadHandle, int ProcessId) SpawnSuspendedWorkerOnDesktop(
        string appPath,
        string commandLine,
        string workingDirectory,
        string desktopFullName)
    {
        char[] cmdBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(cmdBuffer);

        char[] desktopBuffer = new char[desktopFullName.Length + 1];
        desktopFullName.CopyTo(desktopBuffer);

        ProcessInformation procInfo;
        fixed (char* cmdPtr = cmdBuffer)
        fixed (char* desktopPtr = desktopBuffer)
        {
            var startupInfo = new StartupInfoW
            {
                Cb = (uint)sizeof(StartupInfoW),
                Desktop = (nint)desktopPtr,
                Flags = StartfUseShowWindow,
                ShowWindow = SwHideUShort,
            };

            uint flags = CreateSuspended | CreateNoWindow;
            if (!CreateProcessW(
                    appPath,
                    cmdPtr,
                    nint.Zero,
                    nint.Zero,
                    inheritHandles: false,
                    flags,
                    nint.Zero,
                    workingDirectory,
                    in startupInfo,
                    out procInfo))
            {
                int createErr = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    createErr,
                    $"CreateProcessW failed for hidden-desktop prime worker '{appPath}' (Win32 error {createErr}).");
            }
        }

        return (
            new SafeKernelHandle(procInfo.ProcessHandle, ownsHandle: true),
            new SafeKernelHandle(procInfo.ThreadHandle, ownsHandle: true),
            checked((int)procInfo.ProcessId));
    }

    private static long TryReadProcessCreationTimeTicks(SafeKernelHandle processHandle)
    {
        if (GetProcessTimes(processHandle, out NativeFileTime creationTime, out _, out _, out _))
        {
            long rawFileTime = ((long)creationTime.DwHighDateTime << 32) | creationTime.DwLowDateTime;
            if (rawFileTime > 0)
            {
                try
                {
                    return DateTime.FromFileTimeUtc(rawFileTime).Ticks;
                }
                catch (ArgumentOutOfRangeException)
                {
                    return 0L;
                }
            }
        }

        return 0L;
    }

    private static async Task WaitForVerifiedWorkerPipeClientAsync(
        NamedPipeServerStream pipe,
        SecurityIdentifier expectedUserSid,
        int expectedWorkerPid,
        long expectedCreationTicks,
        SafeKernelHandle workerProcessHandle)
    {
        using var connectCts = new CancellationTokenSource(WorkerPipeConnectTimeoutMs);
        using var exitWatchCts = CancellationTokenSource.CreateLinkedTokenSource(connectCts.Token);
        Task exitTask = WaitForKernelHandleExitAsync(workerProcessHandle, exitWatchCts.Token);

        try
        {
            while (!connectCts.Token.IsCancellationRequested)
            {
                using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(connectCts.Token);
                Task connectTask = pipe.WaitForConnectionAsync(attemptCts.Token);
                Task winner = await Task.WhenAny(connectTask, exitTask).ConfigureAwait(false);

                if (ReferenceEquals(winner, exitTask))
                {
                    await attemptCts.CancelAsync().ConfigureAwait(false);
                    try
                    {
                        await connectTask.ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
                    {
                    }

                    if (exitTask.IsCompletedSuccessfully)
                    {
                        throw new IOException(
                            $"Hidden-desktop prime worker PID {expectedWorkerPid} exited before connecting to the worker control pipe.");
                    }

                    throw new TimeoutException(
                        $"Timed out waiting for hidden-desktop prime worker PID {expectedWorkerPid} to connect.");
                }

                await connectTask.ConfigureAwait(false);

                try
                {
                    CallerIdentityInfo client = PipeSecurityHelper.VerifyClientCaller(pipe, expectedUserSid);
                    bool pidMatches = client.ProcessId == expectedWorkerPid;
                    bool ticksMatch = expectedCreationTicks <= 0
                        || client.ProcessCreationTimeUtcTicks == expectedCreationTicks;
                    if (pidMatches && ticksMatch)
                    {
                        return;
                    }
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or Win32Exception or IOException)
                {
                }

                pipe.Disconnect();
            }

            throw new TimeoutException(
                $"Timed out waiting for hidden-desktop prime worker PID {expectedWorkerPid} to connect.");
        }
        finally
        {
            await exitWatchCts.CancelAsync().ConfigureAwait(false);
            try
            {
                await exitTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    private static async Task WaitForKernelHandleExitAsync(
        SafeKernelHandle processHandle,
        CancellationToken cancellationToken)
    {
        nint currentProcess = GetCurrentProcess();
        if (!DuplicateHandle(
                currentProcess,
                processHandle,
                currentProcess,
                out SafeWaitHandle duplicatedWaitHandle,
                SynchronizeAccess,
                inheritHandle: false,
                options: 0u)
            || duplicatedWaitHandle.IsInvalid)
        {
            duplicatedWaitHandle.Dispose();
            int dupErr = Marshal.GetLastPInvokeError();
            throw new Win32Exception(dupErr, $"DuplicateHandle(Synchronize) failed for prime worker process (Win32 error {dupErr}).");
        }

        using var waitHandle = new OwnedProcessWaitHandle(duplicatedWaitHandle);
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisteredWaitHandle? registered = null;
        try
        {
            registered = ThreadPool.RegisterWaitForSingleObject(
                waitHandle,
                static (state, _) => ((TaskCompletionSource)state!).TrySetResult(),
                tcs,
                Timeout.Infinite,
                executeOnlyOnce: true);

            using CancellationTokenRegistration cancelReg = cancellationToken.Register(
                static state => ((TaskCompletionSource)state!).TrySetCanceled(),
                tcs);

            await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            registered?.Unregister(null);
        }
    }

    private static unsafe GuestSessionPrimeResult ExecuteHiddenPrimeOnStaThread(
        GuestSessionPrimeRequest request,
        string password)
    {
        int timeoutMs = Math.Clamp(request.TimeoutMs, MinTimeoutMs, MaxTimeoutMs);
        uint postLoginSettleMs = (uint)Math.Clamp(request.PostLoginSettleMs, MinPostLoginSettleMs, MaxPostLoginSettleMs);
        uint railReadyDisconnectDelayMs = request.UseRailMode && request.RailReadyDisconnectDelayMs is int rawDelay and > 0
            ? (uint)Math.Clamp(rawDelay, MinRailReadyDisconnectDelayMs, MaxRailReadyDisconnectDelayMs)
            : 0u;

        nint ctrlHwnd = nint.Zero;
        nint railCreateShowHook = nint.Zero;
        nint railUncloakHook = nint.Zero;
        NativeHiddenRailHost? host = null;
        RdpClientEventSubscription? subscription = null;
        IMsRdpClient10? client = null;
        var state = new PrimeControlState(railReadyDisconnectDelayMs);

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
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Failed to create hidden prime control window.");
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
                else if (railReadyDisconnectDelayMs > 0u && state.RailChannelReady)
                {
                    _ = PostMessageW(ctrlHwnd, WmAppRailReady, nuint.Zero, nint.Zero);
                }
            };
            if (request.UseRailMode)
            {
                subscription.RemoteWindowDisplayed += (displayed, hwnd, _) =>
                {
                    if (displayed && hwnd != nint.Zero)
                    {
                        CloakAndHideRailWindow(hwnd);
                        state.NotifyRailChannelReady();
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
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Failed to arm prime deadline timer.");
            }

            client.Connect();

            while (GetMessageW(out Win32Msg msg, nint.Zero, 0u, 0u) > 0)
            {
                _ = TranslateMessage(in msg);
                _ = DispatchMessageW(in msg);
            }

            if (IsCleanPrimeDisconnectOutcome(
                    state.LoginCompleted,
                    state.DisconnectStarted,
                    state.ErrorMessage,
                    state.DisconnectReason,
                    state.ExtendedDisconnectReason))
            {
                return new GuestSessionPrimeResult(
                    Success: true,
                    DisconnectReason: state.DisconnectReason,
                    ExtendedDisconnectReason: state.ExtendedDisconnectReason);
            }

            string failureMessage;
            if (!string.IsNullOrWhiteSpace(state.ErrorMessage))
            {
                failureMessage = state.ErrorMessage;
            }
            else if (state.LoginCompleted && !state.DisconnectStarted && state.DisconnectReason is int prematureReason)
            {
                failureMessage = string.Create(
                    CultureInfo.InvariantCulture,
                    $"RDP session disconnected prematurely after logon before priming settle completed (reason={prematureReason}, ext={state.ExtendedDisconnectReason ?? 0}).");
            }
            else if (state.LoginCompleted && state.DisconnectReason is int unexpectedReason)
            {
                failureMessage = string.Create(
                    CultureInfo.InvariantCulture,
                    $"RDP session ended with an unexpected disconnect reason after logon (reason={unexpectedReason}, ext={state.ExtendedDisconnectReason ?? 0}).");
            }
            else if (state.LoginCompleted)
            {
                failureMessage = "RDP logon completed, but clean disconnect did not complete before the session prime exited.";
            }
            else if (state.DisconnectReason is int reason)
            {
                failureMessage = string.Create(
                    CultureInfo.InvariantCulture,
                    $"Disconnected before RDP logon completed (reason={reason}).");
            }
            else
            {
                failureMessage = "Guest RDP logon did not complete before the session prime exited.";
            }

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
                _ = KillTimer(ctrlHwnd, TimerIdRailReadyDisconnect);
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
        uint scalePercent = request.DesktopScalePercent is > 0
            ? RailSessionManager.NormalizeDesktopScaleFactorPercent(request.DesktopScalePercent.Value)
            : RailSessionManager.QueryDesktopScaleFactorPercent();
        uint deviceScalePercent = request.DeviceScalePercent is 100u or 140u or 180u
            ? request.DeviceScalePercent.Value
            : RailSessionManager.ResolveDeviceScaleFactorPercent(scalePercent);

        int desktopWidth;
        int desktopHeight;
        if (request.DesktopWidth is > 0 && request.DesktopHeight is > 0)
        {
            VirtualDesktopSize normalized = RailSessionManager.NormalizeVirtualDesktopSize(
                request.DesktopWidth.Value,
                request.DesktopHeight.Value);
            desktopWidth = normalized.Width;
            desktopHeight = normalized.Height;
        }
        else if (request.UseRailMode)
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
        // Match RailSessionHost DPI properties so subsequent user reconnects attach cleanly
        // without forcing a DPI mode switch, while keeping host-side rendering in software mode
        // on the inactive hidden desktop (guest GPU-PV is completely unaffected).
        extended.SetProperty(new BinaryString("DesktopScaleFactor"), scalePercent);
        extended.SetProperty(new BinaryString("DeviceScaleFactor"), deviceScalePercent);
        extended.SetProperty(new BinaryString("EnableHardwareMode"), false);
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

    private static unsafe bool TryInspectRailPrimeWindow(nint hwnd, out bool isRailWindow, out bool isRailTrayIcon)
    {
        isRailWindow = false;
        isRailTrayIcon = false;
        if (hwnd == nint.Zero || !IsWindow(hwnd))
        {
            return false;
        }

        _ = GetWindowThreadProcessId(hwnd, out uint ownerPid);
        if (ownerPid != (uint)Environment.ProcessId)
        {
            return false;
        }

        char* classBuf = stackalloc char[64];
        int len = GetClassNameW(hwnd, classBuf, 64);
        if (len <= 0)
        {
            return false;
        }

        ReadOnlySpan<char> className = new(classBuf, len);
        if (className.Equals(RailWindowClassName.AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            isRailWindow = true;
            return true;
        }

        if (className.Equals(RailTrayIconClassName.AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            isRailTrayIcon = true;
            return true;
        }

        return false;
    }

    private static void CloakAndHideRailWindow(nint hwnd)
    {
        if (!TryInspectRailPrimeWindow(hwnd, out bool isRailWindow, out _) || !isRailWindow)
        {
            return;
        }

        ApplyCloakAndHide(hwnd);
    }

    private static void ApplyCloakAndHide(nint hwnd)
    {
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
                if (TryInspectRailPrimeWindow(hwnd, out bool isRailWindow, out bool isRailTrayIcon))
                {
                    if (isRailWindow)
                    {
                        ApplyCloakAndHide(hwnd);
                    }

                    if (isRailWindow || isRailTrayIcon)
                    {
                        s_activeState?.NotifyRailChannelReady();
                    }
                }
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
                int err = Marshal.GetLastPInvokeError();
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

                    if (wParam == TimerIdRailReadyDisconnect)
                    {
                        _ = KillTimer(hwnd, TimerIdRailReadyDisconnect);
                        state.PerformDisconnect();
                        return nint.Zero;
                    }

                    if (wParam == TimerIdDisconnectGuard)
                    {
                        _ = KillTimer(hwnd, TimerIdDisconnectGuard);
                        state.RecordFailure("Timed out waiting for RDP OnDisconnected confirmation after Disconnect().");
                        state.RequestQuit();
                        return nint.Zero;
                    }
                }
                else if (msg == WmAppRailReady)
                {
                    state.TryArmRailReadyDisconnect(hwnd);
                    return nint.Zero;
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

    internal static bool IsCleanPrimeDisconnectOutcome(
        bool loginCompleted,
        bool disconnectStarted,
        string? errorMessage,
        int? disconnectReason,
        int? extendedDisconnectReason)
    {
        return loginCompleted
            && disconnectStarted
            && string.IsNullOrWhiteSpace(errorMessage)
            && disconnectReason is int reason
            && !RailSessionManager.IsUnexpectedDisconnectReason(reason, extendedDisconnectReason ?? 0);
    }

    private sealed class PrimeControlState
    {
        private readonly uint _railReadyDisconnectDelayMs;
        private nint _ctrlHwnd;
        private IMsRdpClient10? _client;
        private int _loginCompleted;
        private int _railChannelReady;
        private int _railReadyTimerArmed;
        private int _disconnectStarted;
        private int _quitPosted;

        public PrimeControlState(uint railReadyDisconnectDelayMs)
        {
            _railReadyDisconnectDelayMs = railReadyDisconnectDelayMs;
        }

        public bool LoginCompleted => Volatile.Read(ref _loginCompleted) != 0;

        public bool RailChannelReady => Volatile.Read(ref _railChannelReady) != 0;

        public bool DisconnectStarted => Volatile.Read(ref _disconnectStarted) != 0;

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

        public void NotifyRailChannelReady()
        {
            if (Interlocked.Exchange(ref _railChannelReady, 1) == 0
                && _railReadyDisconnectDelayMs > 0u
                && _ctrlHwnd != nint.Zero)
            {
                _ = PostMessageW(_ctrlHwnd, WmAppRailReady, nuint.Zero, nint.Zero);
            }
        }

        public void TryArmRailReadyDisconnect(nint hwnd)
        {
            if (_railReadyDisconnectDelayMs == 0u
                || !LoginCompleted
                || !RailChannelReady
                || Volatile.Read(ref _disconnectStarted) != 0)
            {
                return;
            }

            if (Interlocked.Exchange(ref _railReadyTimerArmed, 1) != 0)
            {
                return;
            }

            // Keep TimerIdPostLoginSettle armed as a strict ceiling; PerformDisconnect()
            // atomically kills both timers so whichever fires first wins cleanly.
            if (SetTimer(hwnd, TimerIdRailReadyDisconnect, _railReadyDisconnectDelayMs, nint.Zero) == nuint.Zero)
            {
                PerformDisconnect();
            }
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

            if (_ctrlHwnd != nint.Zero)
            {
                _ = KillTimer(_ctrlHwnd, TimerIdPostLoginSettle);
                _ = KillTimer(_ctrlHwnd, TimerIdRailReadyDisconnect);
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
                    RecordFailure("Unable to arm RDP disconnect confirmation timer.");
                    RequestQuit();
                }
            }
            catch (Exception ex) when (ex is COMException or InvalidOperationException)
            {
                RecordFailure($"RDP Disconnect() failed: {ex.Message}");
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

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoW
    {
        public uint Cb;
        public nint Reserved;
        public nint Desktop;
        public nint Title;
        public uint X;
        public uint Y;
        public uint XSize;
        public uint YSize;
        public uint XCountChars;
        public uint YCountChars;
        public uint FillAttribute;
        public uint Flags;
        public ushort ShowWindow;
        public ushort CbReserved2;
        public nint Reserved2;
        public nint StdInput;
        public nint StdOutput;
        public nint StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint ProcessHandle;
        public nint ThreadHandle;
        public uint ProcessId;
        public uint ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeFileTime
    {
        public uint DwLowDateTime;
        public uint DwHighDateTime;
    }

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial SafeDesktopHandle CreateDesktopW(
        string lpszDesktop,
        nint lpszDevice,
        nint pDevmode,
        uint dwFlags,
        uint dwDesiredAccess,
        nint lpsa);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseDesktop(nint hDesktop);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool CreateProcessW(
        string? lpApplicationName,
        char* lpCommandLine,
        nint lpProcessAttributes,
        nint lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
        uint dwCreationFlags,
        nint lpEnvironment,
        string? lpCurrentDirectory,
        in StartupInfoW lpStartupInfo,
        out ProcessInformation lpProcessInformation);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint ResumeThread(SafeKernelHandle hThread);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TerminateProcess(SafeKernelHandle hProcess, uint uExitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint WaitForSingleObject(SafeKernelHandle hHandle, uint dwMilliseconds);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(
        SafeKernelHandle hProcess,
        out NativeFileTime lpCreationTime,
        out NativeFileTime lpExitTime,
        out NativeFileTime lpKernelTime,
        out NativeFileTime lpUserTime);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateHandle(
        nint hSourceProcessHandle,
        SafeKernelHandle hSourceHandle,
        nint hTargetProcessHandle,
        out SafeWaitHandle lpTargetHandle,
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint options);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetCurrentProcess();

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
