using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.GuestAgent.Services;

internal sealed record RailExecOptions(
    string? ExecutablePath,
    string? FilePath,
    string? WorkingDirectory,
    string? Arguments,
    string PipeName = SandvisorConstants.GuestRailTrackerPipeName,
    int GracePeriodSeconds = 30,
    string? DiagnosticLogPath = null,
    bool MonitorInteractiveDesktopWindows = true,
    Func<int>? CustomUserWindowCounter = null,
    int? StartupActivationGraceMs = null,
    int? IdleConfirmationMs = null,
    int? DisconnectedSessionGraceMs = null,
    Func<bool>? CustomSessionDisconnectedCheck = null,
    bool CreateNoWindow = false,
    Func<bool>? CustomOsShutdownCheck = null);

internal static partial class RailProcessLauncher
{
    private enum RailMonitorExitReason
    {
        Idle,
        SessionDisconnected,
        OsShutdown,
    }

    private const int PipeConnectTimeoutMs = 2500;
    private const uint WaitTimeout = 0x00000102u;
    private const int WtsConnectStateInfoClass = 8;
    private const int WtsSessionDisconnected = 4;
    private const uint WtsCurrentSession = 0xFFFFFFFFu;
    private const int SmShuttingDown = 0x2000;
    private const long MaxRailExecLogBytes = 256L * 1024;
    private const int TrimmedRailExecTailBytes = 64 * 1024;

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private static readonly TimeSpan s_pipeIoTimeout = TimeSpan.FromSeconds(3);
    internal static readonly TimeSpan s_suspendedHookAckTimeout = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan s_pollInterval = TimeSpan.FromMilliseconds(350);
    private static readonly TimeSpan s_defaultStartupActivationGrace = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_directExeStartupActivationGrace = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_fastStubExitThreshold = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan s_defaultIdleConfirmation = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan s_windowlessRemnantGrace = TimeSpan.FromSeconds(6);
    private static readonly TimeSpan s_disconnectedRemnantGrace = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan s_defaultDisconnectedSessionGrace = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan s_automationKeepAlivePollInterval = TimeSpan.FromMilliseconds(1500);

    public static async Task<int> RunAsync(
        RailExecOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrWhiteSpace(options.ExecutablePath)
            && string.IsNullOrWhiteSpace(options.FilePath))
        {
            await Console.Error
                .WriteLineAsync("Required option --exe <path> or --file <path> is missing.")
                .ConfigureAwait(false);
            return 2;
        }

        string sessionId = Guid.NewGuid().ToString("N");
        int graceSeconds = Math.Max(0, options.GracePeriodSeconds);
        string? targetPath = !string.IsNullOrWhiteSpace(options.ExecutablePath)
            ? options.ExecutablePath.Trim()
            : options.FilePath?.Trim();

        NamedPipeClientStream? trackerPipe = await TryConnectTrackerPipeAsync(
            options.PipeName,
            cancellationToken).ConfigureAwait(false);

        if (trackerPipe is null && !string.IsNullOrWhiteSpace(options.PipeName))
        {
            AppendDiagnosticLog(
                options,
                "WRN",
                $"RAIL tracker pipe '{options.PipeName}' unavailable; lifecycle tracking degraded.",
                exception: null);
        }

        await using (trackerPipe)
        using (var pipeWriteLock = new SemaphoreSlim(1, 1))
        await using (var jobTracker = new ProcessTreeJobTracker(killOnClose: true))
        {
            if (!string.IsNullOrWhiteSpace(targetPath))
            {
                _ = await TrySendTrackerMessageAsync(
                    trackerPipe,
                    pipeWriteLock,
                    new RailTrackerMessage(
                        Action: RailTrackerActions.PreLaunch,
                        SessionId: sessionId,
                        ProcessId: 0,
                        ActiveProcessCount: 0,
                        GracePeriodSeconds: graceSeconds,
                        TargetPath: targetPath),
                    cancellationToken).ConfigureAwait(false);
            }

            GuestProcessLaunchResult launch;
            try
            {
                launch = GuestProcessStarter.LaunchTarget(
                    jobTracker,
                    options.ExecutablePath,
                    options.FilePath,
                    options.WorkingDirectory,
                    options.Arguments,
                    forceSeparateExplorer: true,
                    onProcessCreatedSuspendedWithHandles: (suspendedPid, _, _) =>
                    {
                        if (suspendedPid <= 0
                            || string.IsNullOrWhiteSpace(options.PipeName)
                            || trackerPipe is null
                            || !trackerPipe.IsConnected)
                        {
                            return;
                        }

                        // Send RegisterSuspended over a dedicated short-lived pipe with a transient
                        // session ID so a 1500 ms Fail-Open timeout can never leave a stale ack in
                        // trackerPipe or desynchronize subsequent AttachPid/Start/Update/Exited frames.
                        var suspendedMessage = new RailTrackerMessage(
                            Action: RailTrackerActions.RegisterSuspended,
                            SessionId: $"{sessionId}-hook",
                            ProcessId: suspendedPid,
                            ActiveProcessCount: 1,
                            GracePeriodSeconds: graceSeconds,
                            TargetPath: targetPath);
                        Task.Run(
                            () => TrySendSuspendedRegistrationAsync(options.PipeName, suspendedMessage, cancellationToken),
                            CancellationToken.None).GetAwaiter().GetResult();
                    },
                    createNoWindow: options.CreateNoWindow);
            }
            catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
            {
                AppendDiagnosticLog(options, "ERR", "LaunchTarget failed", ex);
                _ = await TrySendTrackerMessageAsync(
                    trackerPipe,
                    pipeWriteLock,
                    new RailTrackerMessage(
                        Action: RailTrackerActions.Exited,
                        SessionId: sessionId,
                        ProcessId: Environment.ProcessId,
                        ActiveProcessCount: 0,
                        GracePeriodSeconds: graceSeconds,
                        TargetPath: targetPath,
                        DiagnosticLevel: "ERR",
                        DiagnosticMessage: BuildPipeDiagnosticSummary(options, "LaunchTarget failed", ex)),
                    CancellationToken.None).ConfigureAwait(false);

                if (Console.IsErrorRedirected)
                {
                    await Console.Error
                        .WriteLineAsync($"Process launch failed: {ex.Message}")
                        .ConfigureAwait(false);
                }

                return 1;
            }

            using (launch)
            {
                int launchedPid = launch.ProcessId;
                bool hasElevatedAttach = launch.RequiresElevatedAttach && launchedPid > 0;
                int initialSession0Active = 0;
                bool initialAutomationKeepAlive = false;

                if (hasElevatedAttach)
                {
                    RailTrackerAck? attachAck = await TrySendTrackerMessageAsync(
                        trackerPipe,
                        pipeWriteLock,
                        new RailTrackerMessage(
                            Action: RailTrackerActions.AttachPid,
                            SessionId: sessionId,
                            ProcessId: launchedPid,
                            ActiveProcessCount: 1,
                            GracePeriodSeconds: graceSeconds,
                            TargetPath: targetPath),
                        cancellationToken).ConfigureAwait(false);

                    if (attachAck is { Success: true })
                    {
                        initialSession0Active = Math.Max(0, attachAck.Session0ActiveProcessCount);
                        initialAutomationKeepAlive |= attachAck.AutomationKeepAlive;
                    }
                    else
                    {
                        string attachWarning = string.Create(
                            CultureInfo.InvariantCulture,
                            $"Session 0 attach-pid for elevated PID {launchedPid} failed: {attachAck?.ErrorMessage ?? "RAIL tracker pipe unavailable"}.");
                        AppendDiagnosticLog(options, "WRN", attachWarning, exception: null);
                        _ = await TrySendTrackerMessageAsync(
                            trackerPipe,
                            pipeWriteLock,
                            new RailTrackerMessage(
                                Action: RailTrackerActions.Diagnostic,
                                SessionId: sessionId,
                                ProcessId: launchedPid,
                                TargetPath: targetPath,
                                DiagnosticLevel: "WRN",
                                DiagnosticMessage: BuildPipeDiagnosticSummary(options, attachWarning, exception: null)),
                            CancellationToken.None).ConfigureAwait(false);
                    }
                }

                int initialActiveCount = Math.Max(1, jobTracker.GetActiveProcessCount());

                RailTrackerAck? startAck = await TrySendTrackerMessageAsync(
                    trackerPipe,
                    pipeWriteLock,
                    new RailTrackerMessage(
                        Action: RailTrackerActions.Start,
                        SessionId: sessionId,
                        ProcessId: launchedPid > 0 ? launchedPid : 0,
                        ActiveProcessCount: initialActiveCount,
                        GracePeriodSeconds: graceSeconds,
                        TargetPath: targetPath),
                    cancellationToken).ConfigureAwait(false);

                if (startAck is { Success: true })
                {
                    initialSession0Active = Math.Max(initialSession0Active, startAck.Session0ActiveProcessCount);
                    initialAutomationKeepAlive |= startAck.AutomationKeepAlive;
                }

                int osShutdownDetected = 0;
                var osShutdownReportLock = new Lock();
                Task? osShutdownReportTask = null;

                bool CheckOsShutdown() =>
                    Volatile.Read(ref osShutdownDetected) != 0
                    || (options.CustomOsShutdownCheck?.Invoke() ?? false)
                    || (OperatingSystem.IsWindows() && GetSystemMetrics(SmShuttingDown) != 0);

                Task NotifyOsShutdownOnceAsync()
                {
                    lock (osShutdownReportLock)
                    {
                        osShutdownReportTask ??= TrySendTrackerMessageAsync(
                            trackerPipe,
                            pipeWriteLock,
                            new RailTrackerMessage(
                                Action: RailTrackerActions.OsShutdown,
                                SessionId: sessionId,
                                ProcessId: launchedPid > 0 ? launchedPid : Environment.ProcessId,
                                ActiveProcessCount: 1,
                                GracePeriodSeconds: graceSeconds,
                                TargetPath: targetPath),
                            CancellationToken.None);
                        return osShutdownReportTask;
                    }
                }

                using OsShutdownMessageWindow? shutdownWindow =
                    OperatingSystem.IsWindows() && options.MonitorInteractiveDesktopWindows
                        ? OsShutdownMessageWindow.TryCreate(() =>
                        {
                            Volatile.Write(ref osShutdownDetected, 1);
                            _ = Task.Run(NotifyOsShutdownOnceAsync, CancellationToken.None);
                        })
                        : null;

                RailMonitorExitReason exitReason;
                try
                {
                    exitReason = await MonitorSessionUntilIdleAsync(
                        options,
                        trackerPipe,
                        pipeWriteLock,
                        jobTracker,
                        launch,
                        sessionId,
                        launchedPid,
                        initialActiveCount,
                        hasElevatedAttach,
                        initialSession0Active,
                        initialAutomationKeepAlive,
                        graceSeconds,
                        CheckOsShutdown,
                        cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
                {
                    string monitorError = string.Create(
                        CultureInfo.InvariantCulture,
                        $"Unexpected --rail-exec monitoring failure for session {sessionId} (pid={launchedPid}).");
                    AppendDiagnosticLog(options, "ERR", monitorError, ex);
                    _ = await TrySendTrackerMessageAsync(
                        trackerPipe,
                        pipeWriteLock,
                        new RailTrackerMessage(
                            Action: RailTrackerActions.Diagnostic,
                            SessionId: sessionId,
                            ProcessId: launchedPid > 0 ? launchedPid : Environment.ProcessId,
                            TargetPath: targetPath,
                            DiagnosticLevel: "ERR",
                            DiagnosticMessage: BuildPipeDiagnosticSummary(options, monitorError, ex)),
                        CancellationToken.None).ConfigureAwait(false);
                    throw;
                }

                if (exitReason == RailMonitorExitReason.OsShutdown || CheckOsShutdown())
                {
                    await NotifyOsShutdownOnceAsync().ConfigureAwait(false);
                    return 0;
                }

                bool exitedDueToDisconnect = exitReason == RailMonitorExitReason.SessionDisconnected;
                string? disconnectDiagnostic = null;
                if (exitedDueToDisconnect)
                {
                    string disconnectWarning = string.Create(
                        CultureInfo.InvariantCulture,
                        $"Interactive RDP session remained disconnected; terminating --rail-exec session {sessionId} (pid={launchedPid}).");
                    AppendDiagnosticLog(options, "WRN", disconnectWarning, exception: null);
                    disconnectDiagnostic = BuildPipeDiagnosticSummary(options, disconnectWarning, exception: null);
                }

                _ = await TrySendTrackerMessageAsync(
                    trackerPipe,
                    pipeWriteLock,
                    new RailTrackerMessage(
                        Action: RailTrackerActions.Exited,
                        SessionId: sessionId,
                        ProcessId: launchedPid > 0 ? launchedPid : Environment.ProcessId,
                        ActiveProcessCount: 0,
                        GracePeriodSeconds: graceSeconds,
                        TargetPath: targetPath,
                        TerminateOrphanedElevated: exitedDueToDisconnect,
                        DiagnosticLevel: disconnectDiagnostic is not null ? "WRN" : null,
                        DiagnosticMessage: disconnectDiagnostic),
                    CancellationToken.None).ConfigureAwait(false);
            }
        }

        return 0;
    }

    private static async Task<RailMonitorExitReason> MonitorSessionUntilIdleAsync(
        RailExecOptions options,
        NamedPipeClientStream? trackerPipe,
        SemaphoreSlim pipeWriteLock,
        ProcessTreeJobTracker jobTracker,
        GuestProcessLaunchResult launch,
        string sessionId,
        int launchedPid,
        int lastReportedCount,
        bool hasElevatedAttach,
        int initialSession0Active,
        bool initialAutomationKeepAlive,
        int graceSeconds,
        Func<bool> isOsShutdownDetected,
        CancellationToken cancellationToken)
    {
        bool monitorWindows = options.MonitorInteractiveDesktopWindows || options.CustomUserWindowCounter is not null;
        Func<int> countUserWindows = options.CustomUserWindowCounter
            ?? GuestInteractiveWindowMonitor.CountActiveUserWindows;
        Func<bool> isSessionDisconnected = options.CustomSessionDisconnectedCheck
            ?? IsCurrentInteractiveSessionDisconnected;

        bool isShellOrExplorerActivation = IsShellOrExplorerTarget(options, launch);
        TimeSpan shellStartupActivationGrace = options.StartupActivationGraceMs.HasValue
            ? TimeSpan.FromMilliseconds(Math.Max(0, options.StartupActivationGraceMs.Value))
            : s_defaultStartupActivationGrace;
        TimeSpan directExeStartupActivationGrace = options.StartupActivationGraceMs.HasValue
            ? TimeSpan.FromMilliseconds(Math.Max(0, options.StartupActivationGraceMs.Value))
            : s_directExeStartupActivationGrace;
        TimeSpan idleConfirmation = options.IdleConfirmationMs.HasValue
            ? TimeSpan.FromMilliseconds(Math.Max(0, options.IdleConfirmationMs.Value))
            : (monitorWindows ? s_defaultIdleConfirmation : TimeSpan.Zero);
        TimeSpan disconnectedSessionGrace = options.DisconnectedSessionGraceMs.HasValue
            ? TimeSpan.FromMilliseconds(Math.Max(0, options.DisconnectedSessionGraceMs.Value))
            : s_defaultDisconnectedSessionGrace;

        long launchTimestamp = Stopwatch.GetTimestamp();
        long? idleSinceTimestamp = null;
        long? windowlessSinceTimestamp = null;
        long? sessionDisconnectedSinceTimestamp = null;
        bool sawUserWindow = false;
        bool observedFastDirectExeStubExit = false;
        int lastSentCount = lastReportedCount;
        int session0ElevatedActive = Math.Max(0, initialSession0Active);
        bool automationKeepAlive = initialAutomationKeepAlive;
        long lastSession0PollTimestamp = Stopwatch.GetTimestamp();

        while (!cancellationToken.IsCancellationRequested)
        {
            if (isOsShutdownDetected())
            {
                return RailMonitorExitReason.OsShutdown;
            }

            int jobActive;
            try
            {
                jobActive = jobTracker.GetActiveProcessCount();
            }
            catch (ObjectDisposedException)
            {
                jobActive = 0;
            }

            bool elevatedAlive = IsProcessHandleAlive(launch.ElevatedProcessHandle);
            int userWindows = 0;
            if (monitorWindows)
            {
                try
                {
                    userWindows = Math.Max(0, countUserWindows());
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    userWindows = 0;
                }

                if (userWindows > 0)
                {
                    sawUserWindow = true;
                }
            }

            bool sessionDisconnected = (monitorWindows || options.CustomSessionDisconnectedCheck is not null)
                && isSessionDisconnected();

            int localActive = jobActive + (elevatedAlive ? 1 : 0) + userWindows;
            bool needsKeepAliveHeartbeat = (userWindows == 0 || sessionDisconnected || automationKeepAlive)
                && Stopwatch.GetElapsedTime(lastSession0PollTimestamp) >= s_automationKeepAlivePollInterval;
            bool shouldPollSession0 = trackerPipe is not null
                && (localActive != lastSentCount
                    || ((hasElevatedAttach || session0ElevatedActive > 0) && localActive == 0)
                    || needsKeepAliveHeartbeat);

            if (shouldPollSession0)
            {
                lastSentCount = localActive;
                lastSession0PollTimestamp = Stopwatch.GetTimestamp();
                RailTrackerAck? updateAck = await TrySendTrackerMessageAsync(
                    trackerPipe,
                    pipeWriteLock,
                    new RailTrackerMessage(
                        Action: RailTrackerActions.Update,
                        SessionId: sessionId,
                        ProcessId: launchedPid > 0 ? launchedPid : Environment.ProcessId,
                        ActiveProcessCount: localActive,
                        GracePeriodSeconds: graceSeconds),
                    cancellationToken).ConfigureAwait(false);

                session0ElevatedActive = updateAck is { Success: true }
                    ? Math.Max(0, updateAck.Session0ActiveProcessCount)
                    : 0;
                automationKeepAlive = updateAck is { Success: true, AutomationKeepAlive: true };
            }

            if (sessionDisconnected && !automationKeepAlive)
            {
                sessionDisconnectedSinceTimestamp ??= Stopwatch.GetTimestamp();
                if (Stopwatch.GetElapsedTime(sessionDisconnectedSinceTimestamp.Value) >= disconnectedSessionGrace)
                {
                    return isOsShutdownDetected()
                        ? RailMonitorExitReason.OsShutdown
                        : RailMonitorExitReason.SessionDisconnected;
                }
            }
            else
            {
                sessionDisconnectedSinceTimestamp = null;
            }

            int activeUnits = localActive + session0ElevatedActive;
            if (!automationKeepAlive
                && monitorWindows
                && sawUserWindow
                && userWindows == 0
                && !elevatedAlive
                && session0ElevatedActive == 0)
            {
                // Modern Windows 11 GUI apps (MSIX Notepad + WebView2, Edge/Chrome Crashpad, Electron)
                // frequently leave windowless background helper processes alive inside jobTracker after
                // the user closes the last window. Minimized-to-taskbar windows still report userWindows >= 1.
                windowlessSinceTimestamp ??= Stopwatch.GetTimestamp();
                TimeSpan remnantGrace = sessionDisconnected
                    ? s_disconnectedRemnantGrace
                    : s_windowlessRemnantGrace;
                if (Stopwatch.GetElapsedTime(windowlessSinceTimestamp.Value) >= remnantGrace)
                {
                    return isOsShutdownDetected()
                        ? RailMonitorExitReason.OsShutdown
                        : RailMonitorExitReason.Idle;
                }
            }
            else
            {
                windowlessSinceTimestamp = null;
            }

            if (automationKeepAlive || activeUnits > 0)
            {
                idleSinceTimestamp = null;
            }
            else
            {
                TimeSpan elapsedSinceLaunch = Stopwatch.GetElapsedTime(launchTimestamp);

                if (!isShellOrExplorerActivation
                    && !sawUserWindow
                    && elapsedSinceLaunch < s_fastStubExitThreshold)
                {
                    observedFastDirectExeStubExit = true;
                }

                // Hold while waiting for an initial user window to materialize:
                // - 10s for shell/Explorer/MSIX targets (ShellExecuteEx handoffs / DCOM brokers),
                // - 5s for direct EXEs whose initial launcher stub exited quickly (< 1.5s) such as
                //   Electron/Squirrel/browser single-instance handoffs.
                TimeSpan effectiveStartupGrace = isShellOrExplorerActivation
                    ? shellStartupActivationGrace
                    : (observedFastDirectExeStubExit ? directExeStartupActivationGrace : TimeSpan.Zero);

                bool waitingForStartupWindow = monitorWindows
                    && !sawUserWindow
                    && effectiveStartupGrace > TimeSpan.Zero
                    && elapsedSinceLaunch < effectiveStartupGrace;

                if (!waitingForStartupWindow)
                {
                    idleSinceTimestamp ??= Stopwatch.GetTimestamp();
                    if (Stopwatch.GetElapsedTime(idleSinceTimestamp.Value) >= idleConfirmation)
                    {
                        return isOsShutdownDetected()
                            ? RailMonitorExitReason.OsShutdown
                            : RailMonitorExitReason.Idle;
                    }
                }
            }

            await Task.Delay(s_pollInterval, cancellationToken).ConfigureAwait(false);
        }

        return isOsShutdownDetected()
            ? RailMonitorExitReason.OsShutdown
            : RailMonitorExitReason.Idle;
    }

    private static bool IsShellOrExplorerTarget(RailExecOptions options, GuestProcessLaunchResult launch)
    {
        if (launch.ProcessId <= 0 || launch.RequiresElevatedAttach)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(options.ExecutablePath)
            && GuestProcessStarter.IsExplorerExecutable(options.ExecutablePath))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(options.FilePath))
        {
            if (Directory.Exists(options.FilePath))
            {
                return true;
            }

            string ext = Path.GetExtension(options.FilePath);
            if (!ext.Equals(".exe", StringComparison.OrdinalIgnoreCase)
                && !ext.Equals(".com", StringComparison.OrdinalIgnoreCase)
                && !ext.Equals(".bat", StringComparison.OrdinalIgnoreCase)
                && !ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase)
                && !ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsProcessHandleAlive(SafeKernelHandle? handle)
    {
        if (handle is null || handle.IsInvalid || handle.IsClosed)
        {
            return false;
        }

        bool refAdded = false;
        try
        {
            handle.DangerousAddRef(ref refAdded);
            return WaitForSingleObject(handle.DangerousGetHandle(), 0u) == WaitTimeout;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
        finally
        {
            if (refAdded)
            {
                handle.DangerousRelease();
            }
        }
    }

    private static async Task<NamedPipeClientStream?> TryConnectTrackerPipeAsync(
        string pipeName,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(pipeName))
        {
            return null;
        }

        var pipe = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);

        try
        {
            await pipe.ConnectAsync(PipeConnectTimeoutMs, cancellationToken).ConfigureAwait(false);
            return pipe;
        }
        catch (TimeoutException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            return null;
        }
        catch (IOException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            return null;
        }
    }

    private static async Task<RailTrackerAck?> TrySendTrackerMessageAsync(
        NamedPipeClientStream? pipe,
        SemaphoreSlim pipeWriteLock,
        RailTrackerMessage message,
        CancellationToken cancellationToken)
    {
        if (pipe is null || !pipe.IsConnected)
        {
            return null;
        }

        bool lockAcquired = false;
        try
        {
            using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            ioCts.CancelAfter(s_pipeIoTimeout);

            await pipeWriteLock.WaitAsync(ioCts.Token).ConfigureAwait(false);
            lockAcquired = true;

            if (!pipe.IsConnected)
            {
                return null;
            }

            await IpcFraming.SendAsync(
                pipe,
                message,
                RailTrackerJsonContext.Default.RailTrackerMessage,
                ioCts.Token).ConfigureAwait(false);

            return await IpcFraming.ReceiveAsync(
                pipe,
                RailTrackerJsonContext.Default.RailTrackerAck,
                ioCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
        finally
        {
            if (lockAcquired)
            {
                pipeWriteLock.Release();
            }
        }
    }

    private static async Task TrySendSuspendedRegistrationAsync(
        string pipeName,
        RailTrackerMessage message,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(pipeName))
        {
            return;
        }

        using var hookCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        hookCts.CancelAfter(s_suspendedHookAckTimeout);

        var dedicatedPipe = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);

        try
        {
            await using (dedicatedPipe.ConfigureAwait(false))
            {
                await dedicatedPipe.ConnectAsync(hookCts.Token).ConfigureAwait(false);
                await IpcFraming.SendAsync(
                    dedicatedPipe,
                    message,
                    RailTrackerJsonContext.Default.RailTrackerMessage,
                    hookCts.Token).ConfigureAwait(false);
                _ = await IpcFraming.ReceiveAsync(
                    dedicatedPipe,
                    RailTrackerJsonContext.Default.RailTrackerAck,
                    hookCts.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Fail-Open: 1500 ms suspended handoff timeout MUST NEVER block or fail launch.
        }
        catch (TimeoutException)
        {
            // Fail-Open: transient connect timeout MUST NEVER block or fail launch.
        }
        catch (IOException)
        {
            // Fail-Open: transient pipe error MUST NEVER block or fail launch.
        }
        catch (UnauthorizedAccessException)
        {
            // Fail-Open: pipe ACL error MUST NEVER block or fail launch.
        }
    }

    private static string BuildPipeDiagnosticSummary(
        RailExecOptions options,
        string summary,
        Exception? exception)
    {
        var sb = new StringBuilder(256);
        sb.Append(summary);
        sb.Append(" | exe='");
        sb.Append(options.ExecutablePath ?? string.Empty);
        sb.Append("' file='");
        sb.Append(options.FilePath ?? string.Empty);
        sb.Append("' workdir='");
        sb.Append(options.WorkingDirectory ?? string.Empty);
        sb.Append("' hasArgs=");
        sb.Append(!string.IsNullOrWhiteSpace(options.Arguments));

        if (exception is not null)
        {
            DiagnosticExceptionFormatter.AppendException(sb, exception, includeLeadingSeparator: true, maxDepth: 3);
        }

        return DiagnosticExceptionFormatter.TruncateSingleLine(sb.ToString(), 2048);
    }

    private static void AppendDiagnosticLog(
        RailExecOptions options,
        string levelTag,
        string summary,
        Exception? exception)
    {
        // Avoid writing any diagnostic files inside the guest unless an explicit log path is configured.
        if (string.IsNullOrWhiteSpace(options.DiagnosticLogPath))
        {
            return;
        }

        try
        {
            string logPath = options.DiagnosticLogPath;

            string? parentDir = Path.GetDirectoryName(logPath);
            if (!string.IsNullOrWhiteSpace(parentDir))
            {
                Directory.CreateDirectory(parentDir);
            }

            TrimDiagnosticLogIfOversized(logPath);

            string nativeCode = exception is Win32Exception win32
                ? string.Create(CultureInfo.InvariantCulture, $" (Win32={win32.NativeErrorCode})")
                : string.Empty;
            string detail = exception is not null
                ? $"{Environment.NewLine}{exception.GetType().FullName}{nativeCode}: {exception.Message}{Environment.NewLine}{exception.StackTrace}"
                : string.Empty;
            bool hasArgs = !string.IsNullOrWhiteSpace(options.Arguments);
            string entry = string.Create(
                CultureInfo.InvariantCulture,
                $"[{DateTimeOffset.UtcNow:O}] [{levelTag}] {summary} | exe='{options.ExecutablePath}' file='{options.FilePath}' workdir='{options.WorkingDirectory}' hasArgs={hasArgs}{detail}{Environment.NewLine}");

            using var stream = new FileStream(
                logPath,
                FileMode.Append,
                FileAccess.Write,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 4096,
                FileOptions.None);
            byte[] bytes = s_utf8NoBom.GetBytes(entry);
            stream.Write(bytes, 0, bytes.Length);
            stream.Flush();
        }
        catch (IOException)
        {
            // Best-effort diagnostic logging.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort diagnostic logging.
        }
    }

    private static void TrimDiagnosticLogIfOversized(string logPath)
    {
        try
        {
            var info = new FileInfo(logPath);
            if (!info.Exists || info.Length <= MaxRailExecLogBytes)
            {
                return;
            }

            byte[] tailBytes;
            int tailRead;
            using (var readStream = new FileStream(
                logPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete))
            {
                long length = readStream.Length;
                if (length <= MaxRailExecLogBytes)
                {
                    return;
                }

                int bytesToKeep = (int)Math.Min(length, TrimmedRailExecTailBytes);
                readStream.Seek(length - bytesToKeep, SeekOrigin.Begin);
                tailBytes = new byte[bytesToKeep];
                tailRead = 0;
                while (tailRead < bytesToKeep)
                {
                    int read = readStream.Read(tailBytes, tailRead, bytesToKeep - tailRead);
                    if (read <= 0)
                    {
                        break;
                    }

                    tailRead += read;
                }
            }

            string tailText = Encoding.UTF8.GetString(tailBytes, 0, tailRead);
            int firstNewLine = tailText.IndexOf('\n');
            if (firstNewLine >= 0 && firstNewLine + 1 < tailText.Length)
            {
                tailText = tailText[(firstNewLine + 1)..];
            }

            string header = string.Create(
                CultureInfo.InvariantCulture,
                $"[{DateTimeOffset.UtcNow:O}] [INF] Rolled diagnostic log after exceeding {MaxRailExecLogBytes} bytes.{Environment.NewLine}");

            using var writeStream = new FileStream(
                logPath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.ReadWrite | FileShare.Delete);
            byte[] combined = s_utf8NoBom.GetBytes(header + tailText);
            writeStream.Write(combined, 0, combined.Length);
            writeStream.Flush();
        }
        catch (IOException)
        {
            // Best-effort log size cap.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort log size cap.
        }
    }

    private static unsafe bool IsCurrentInteractiveSessionDisconnected()
    {
        if (!WtsQuerySessionInformationW(
                nint.Zero,
                WtsCurrentSession,
                WtsConnectStateInfoClass,
                out nint buffer,
                out uint bytesReturned)
            || buffer == nint.Zero)
        {
            return false;
        }

        try
        {
            if (bytesReturned < sizeof(int))
            {
                return false;
            }

            int state = *(int*)buffer;
            return state == WtsSessionDisconnected;
        }
        finally
        {
            WtsFreeMemory(buffer);
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint WaitForSingleObject(nint hHandle, uint dwMilliseconds);

    [LibraryImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WtsQuerySessionInformationW(
        nint hServer,
        uint sessionId,
        int wtsInfoClass,
        out nint ppBuffer,
        out uint pBytesReturned);

    [LibraryImport("wtsapi32.dll", EntryPoint = "WTSFreeMemory")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void WtsFreeMemory(nint pMemory);

    [LibraryImport("user32.dll", EntryPoint = "GetSystemMetrics")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetSystemMetrics(int nIndex);

    /// <summary>
    /// Hidden top-level Win32 window (never <c>HWND_MESSAGE</c>) that receives <c>WM_QUERYENDSESSION</c>
    /// and <c>WM_ENDSESSION</c> broadcasts so <c>--rail-exec</c> detects guest OS shutdown/reboot
    /// before user-session applications exit.
    /// </summary>
    private sealed unsafe partial class OsShutdownMessageWindow : IDisposable
    {
        private const uint WmDestroy = 0x0002u;
        private const uint WmClose = 0x0010u;
        private const uint WmQueryEndSession = 0x0011u;
        private const uint WmEndSession = 0x0016u;
        private const uint WsOverlapped = 0x00000000u;
        private const ulong EndSessionCloseApp = 0x00000001UL;
        private const ulong EndSessionLogoff = 0x80000000UL;

        private static readonly ConcurrentDictionary<nint, Action> s_windowCallbacks = new();

        private readonly Action _onOsShutdown;
        private readonly string _className;
        private readonly ManualResetEventSlim _readyEvent = new(initialState: false);
        private readonly Thread _messageThread;
        private nint _hwnd;
        private int _disposed;

        private OsShutdownMessageWindow(Action onOsShutdown)
        {
            _onOsShutdown = onOsShutdown;
            _className = "SvRailShutdown_" + Guid.NewGuid().ToString("N");
            _messageThread = new Thread(RunMessageLoop)
            {
                IsBackground = true,
                Name = "RailOsShutdownMonitor",
            };
            _messageThread.Start();
        }

        public static OsShutdownMessageWindow? TryCreate(Action onOsShutdown)
        {
            var window = new OsShutdownMessageWindow(onOsShutdown);
            if (!window._readyEvent.Wait(TimeSpan.FromSeconds(2)) || Volatile.Read(ref window._hwnd) == nint.Zero)
            {
                window.Dispose();
                return null;
            }

            return window;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            nint hwnd = Volatile.Read(ref _hwnd);
            if (hwnd != nint.Zero)
            {
                _ = s_windowCallbacks.TryRemove(hwnd, out _);
                _ = PostMessageW(hwnd, WmClose, nuint.Zero, nint.Zero);
            }

            if (_messageThread.IsAlive && _messageThread != Thread.CurrentThread)
            {
                _ = _messageThread.Join(TimeSpan.FromMilliseconds(500));
            }

            _readyEvent.Dispose();
        }

        private void RunMessageLoop()
        {
            nint instance = GetModuleHandleW(null);
            ushort classAtom = 0;
            nint hwnd = nint.Zero;

            try
            {
                fixed (char* classNamePtr = _className)
                {
                    var wndClass = new WndClassExW
                    {
                        Size = (uint)sizeof(WndClassExW),
                        WndProc = &WndProc,
                        Instance = instance,
                        ClassName = classNamePtr,
                    };

                    classAtom = RegisterClassExW(ref wndClass);
                    if (classAtom == 0)
                    {
                        return;
                    }

                    // Top-level hidden window (hwndParent = nint.Zero); HWND_MESSAGE never receives WM_ENDSESSION.
                    hwnd = CreateWindowExW(
                        exStyle: 0u,
                        className: _className,
                        windowName: string.Empty,
                        style: WsOverlapped,
                        x: 0,
                        y: 0,
                        width: 0,
                        height: 0,
                        parent: nint.Zero,
                        menu: nint.Zero,
                        instance: instance,
                        param: nint.Zero);

                    if (hwnd == nint.Zero)
                    {
                        return;
                    }

                    s_windowCallbacks[hwnd] = _onOsShutdown;
                    Volatile.Write(ref _hwnd, hwnd);
                }
            }
            finally
            {
                try
                {
                    _readyEvent.Set();
                }
                catch (ObjectDisposedException)
                {
                }
            }

            try
            {
                while (GetMessageW(out Win32Msg msg, nint.Zero, 0u, 0u) > 0)
                {
                    _ = TranslateMessage(ref msg);
                    _ = DispatchMessageW(ref msg);
                }
            }
            finally
            {
                Volatile.Write(ref _hwnd, nint.Zero);
                if (hwnd != nint.Zero)
                {
                    _ = s_windowCallbacks.TryRemove(hwnd, out _);
                }

                if (classAtom != 0)
                {
                    _ = UnregisterClassW(_className, instance);
                }
            }
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
        private static nint WndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
        {
            switch (msg)
            {
                case WmQueryEndSession:
                    // Always allow OS shutdown without prematurely signaling (another app may still veto).
                    return 1;

                case WmEndSession:
                    // Require kernel-authoritative SM_SHUTTINGDOWN so untrusted Medium-IL guest apps
                    // cannot forge SendMessage(WM_ENDSESSION) to disable ephemeral exit tracking.
                    if (wParam != 0
                        && (((ulong)lParam) & (EndSessionLogoff | EndSessionCloseApp)) == 0UL
                        && GetSystemMetrics(SmShuttingDown) != 0
                        && s_windowCallbacks.TryGetValue(hwnd, out Action? onOsShutdown))
                    {
                        onOsShutdown();
                    }

                    return nint.Zero;

                case WmClose:
                    _ = DestroyWindow(hwnd);
                    return nint.Zero;

                case WmDestroy:
                    PostQuitMessage(0);
                    return nint.Zero;

                default:
                    return DefWindowProcW(hwnd, msg, wParam, lParam);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WndClassExW
        {
            public uint Size;
            public uint Style;
            public delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nint> WndProc;
            public int ClsExtra;
            public int WndExtra;
            public nint Instance;
            public nint Icon;
            public nint Cursor;
            public nint Background;
            public char* MenuName;
            public char* ClassName;
            public nint IconSm;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Win32Msg
        {
            public nint Hwnd;
            public uint Message;
            public nuint WParam;
            public nint LParam;
            public uint Time;
            public int PtX;
            public int PtY;
        }

        [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial nint GetModuleHandleW(string? moduleName);

        [LibraryImport("user32.dll", EntryPoint = "RegisterClassExW", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial ushort RegisterClassExW(ref WndClassExW lpwcx);

        [LibraryImport("user32.dll", EntryPoint = "UnregisterClassW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool UnregisterClassW(string className, nint instance);

        [LibraryImport("user32.dll", EntryPoint = "CreateWindowExW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial nint CreateWindowExW(
            uint exStyle,
            string className,
            string windowName,
            uint style,
            int x,
            int y,
            int width,
            int height,
            nint parent,
            nint menu,
            nint instance,
            nint param);

        [LibraryImport("user32.dll", EntryPoint = "DestroyWindow", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool DestroyWindow(nint hwnd);

        [LibraryImport("user32.dll", EntryPoint = "PostMessageW", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool PostMessageW(nint hwnd, uint msg, nuint wParam, nint lParam);

        [LibraryImport("user32.dll", EntryPoint = "GetMessageW", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial int GetMessageW(out Win32Msg msg, nint hwnd, uint msgFilterMin, uint msgFilterMax);

        [LibraryImport("user32.dll", EntryPoint = "TranslateMessage")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool TranslateMessage(ref Win32Msg msg);

        [LibraryImport("user32.dll", EntryPoint = "DispatchMessageW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial nint DispatchMessageW(ref Win32Msg msg);

        [LibraryImport("user32.dll", EntryPoint = "PostQuitMessage")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial void PostQuitMessage(int exitCode);

        [LibraryImport("user32.dll", EntryPoint = "DefWindowProcW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial nint DefWindowProcW(nint hwnd, uint msg, nuint wParam, nint lParam);
    }
}
