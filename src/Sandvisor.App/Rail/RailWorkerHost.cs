using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Security.Principal;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Simple;
using Avalonia.Threading;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.Rail;

public readonly record struct RailWorkerOptions(
    string SandboxId,
    string PipeName,
    int? ParentProcessId,
    bool DebugLoggingEnabled = false,
    bool FullDesktop = false);

/// <summary>
/// Isolated out-of-process RAIL worker entry point (<c>Sandvisor.App.exe --rail-worker</c>).
/// Hosts <c>mstscax.dll</c> / <c>Devolutions.MsRdpEx</c> and <see cref="SandboxBorderManager"/>
/// strictly outside the main Sandvisor UI process so RDP ActiveX hooks never overwrite
/// the dashboard's taskbar identity or break Avalonia Drag &amp; Drop.
/// Headless RAIL sessions run on a pure Win32 STA dispatcher (<see cref="Win32StaDispatcher"/>)
/// with zero Avalonia initialization; Full-Desktop template editing opts into Avalonia via
/// <c>--full-desktop</c>.
/// </summary>
public static class RailWorkerHost
{
    public const string WorkerFlag = "--rail-worker";
    public const string SandboxIdFlag = "--sandbox-id";
    public const string PipeFlag = "--pipe";
    public const string ParentPidFlag = "--parent-pid";
    public const string DebugFlag = "--debug";
    public const string FullDesktopFlag = "--full-desktop";

    public static bool IsWorkerCommandLine(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);

        for (int i = 0; i < args.Count; i++)
        {
            if (string.Equals(args[i], WorkerFlag, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool TryParseCommandLine(IReadOnlyList<string> args, out RailWorkerOptions options)
    {
        ArgumentNullException.ThrowIfNull(args);

        bool hasWorkerFlag = false;
        bool debugLoggingEnabled = false;
        bool fullDesktop = false;
        string? sandboxId = null;
        string? pipeName = null;
        int? parentPid = null;

        for (int i = 0; i < args.Count; i++)
        {
            string current = args[i];
            if (string.Equals(current, WorkerFlag, StringComparison.OrdinalIgnoreCase))
            {
                hasWorkerFlag = true;
            }
            else if (string.Equals(current, DebugFlag, StringComparison.OrdinalIgnoreCase))
            {
                debugLoggingEnabled = true;
            }
            else if (string.Equals(current, FullDesktopFlag, StringComparison.OrdinalIgnoreCase))
            {
                fullDesktop = true;
            }
            else if (string.Equals(current, SandboxIdFlag, StringComparison.OrdinalIgnoreCase) && i + 1 < args.Count)
            {
                sandboxId = args[++i];
            }
            else if (string.Equals(current, PipeFlag, StringComparison.OrdinalIgnoreCase) && i + 1 < args.Count)
            {
                pipeName = args[++i];
            }
            else if (string.Equals(current, ParentPidFlag, StringComparison.OrdinalIgnoreCase) && i + 1 < args.Count)
            {
                string rawPid = args[++i];
                if (int.TryParse(rawPid, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedPid)
                    && parsedPid > 0)
                {
                    parentPid = parsedPid;
                }
            }
        }

        if (!hasWorkerFlag
            || string.IsNullOrWhiteSpace(sandboxId)
            || string.IsNullOrWhiteSpace(pipeName))
        {
            options = default;
            return false;
        }

        options = new RailWorkerOptions(
            sandboxId.Trim(),
            pipeName.Trim(),
            parentPid,
            debugLoggingEnabled,
            fullDesktop);
        return true;
    }

    public static int Run(string[] args)
    {
        long processStartTimestamp = Stopwatch.GetTimestamp();
        if (!TryParseCommandLine(args, out RailWorkerOptions options))
        {
            return 2;
        }

        string logsDirectory = DiagnosticLogPaths.GetUserLogsDirectory();
        RollingDiagnosticLogger.PrunePrefixFiles(logsDirectory, "rail-worker", 10);
        string sandboxToken = DiagnosticLogPaths.SanitizeFileToken(options.SandboxId, "sandbox");
        using var logger = new RollingDiagnosticLogger(
            logsDirectory,
            $"rail-worker-{sandboxToken}",
            options.DebugLoggingEnabled,
            maxRetainedFiles: 10);

        void OnUnhandledException(object sender, UnhandledExceptionEventArgs e)
        {
            var ex = e.ExceptionObject as Exception;
            string message = ex is null
                ? $"Unhandled worker exception (isTerminating={e.IsTerminating}): {e.ExceptionObject}"
                : $"Unhandled worker exception (isTerminating={e.IsTerminating}).";
            if (e.IsTerminating)
            {
                logger.Critical("WorkerUnhandledException", message, ex);
            }
            else
            {
                logger.Error("WorkerUnhandledException", message, ex);
            }
        }

        void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
        {
            logger.Error("WorkerTaskScheduler", "Unobserved task exception in RAIL worker.", e.Exception);
        }

        AppDomain.CurrentDomain.UnhandledException += OnUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

        try
        {
            string compactDisplaySummary = CaptureStartupDisplaySummary(logger, options);

            // Assign a per-sandbox AppUserModelID BEFORE Avalonia/MsRdpEx initializes so Windows
            // groups this sandbox's RAIL windows separately from Sandvisor.DesktopApp.
            _ = ProcessAppUserModelId.TrySet(ProcessAppUserModelId.BuildWorkerAppUserModelId(options.SandboxId));

            int exitCode = options.FullDesktop
                ? RunFullDesktopWorker(options, logger, compactDisplaySummary, processStartTimestamp)
                : RunHeadlessWorker(options, logger, compactDisplaySummary, processStartTimestamp);

            logger.Info("WorkerShutdown", $"RAIL worker exiting sandbox='{options.SandboxId}' exitCode={exitCode}.");
            return exitCode;
        }
        finally
        {
            AppDomain.CurrentDomain.UnhandledException -= OnUnhandledException;
            TaskScheduler.UnobservedTaskException -= OnUnobservedTaskException;
        }
    }

    private static int RunHeadlessWorker(
        RailWorkerOptions options,
        RollingDiagnosticLogger logger,
        string compactDisplaySummary,
        long processStartTimestamp)
    {
        using var staDispatcher = new Win32StaDispatcher();
        using var coordinator = new RailWorkerSessionCoordinator(
            options,
            staDispatcher,
            logger,
            compactDisplaySummary,
            processStartTimestamp);

        _ = coordinator.RunAsync();
        return staDispatcher.Run();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int RunFullDesktopWorker(
        RailWorkerOptions options,
        RollingDiagnosticLogger logger,
        string compactDisplaySummary,
        long processStartTimestamp)
    {
        return AppBuilder.Configure(() => new RailWorkerApplication(options, logger, compactDisplaySummary, processStartTimestamp))
            .UsePlatformDetect()
            .LogToTrace()
            .StartWithClassicDesktopLifetime([], ShutdownMode.OnExplicitShutdown);
    }

    private static string CaptureStartupDisplaySummary(RollingDiagnosticLogger logger, RailWorkerOptions options)
    {
        logger.Info(
            "WorkerStartup",
            $"Starting RAIL worker sandbox='{options.SandboxId}' pipe='{options.PipeName}' parentPid={options.ParentProcessId?.ToString(CultureInfo.InvariantCulture) ?? "none"} fullDesktop={options.FullDesktop} debug={options.DebugLoggingEnabled} arch={System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}.");

        try
        {
            HostDisplayTopologySnapshot snapshot = HostDisplayTopology.Capture();
            logger.Info("DisplayTopology", snapshot.FormatSummary());
            return snapshot.FormatCompactLine();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            logger.Warning("DisplayTopology", "Failed to capture startup display topology.", ex);
            return $"displays=unavailable ({ex.Message})";
        }
    }

    private sealed class AvaloniaStaDispatcher(IClassicDesktopStyleApplicationLifetime desktop) : IRailStaDispatcher
    {
        private readonly IClassicDesktopStyleApplicationLifetime _desktop = desktop;

        public bool CheckAccess() => Dispatcher.UIThread.CheckAccess();

        public void Post(Action action) => Dispatcher.UIThread.Post(action);

        public Task InvokeAsync(Action action) => Dispatcher.UIThread.InvokeAsync(action).GetTask();

        public Task<T> InvokeAsync<T>(Func<T> func) => Dispatcher.UIThread.InvokeAsync(func).GetTask();

        public void RequestShutdown(int exitCode, Action? onBeforeQuit = null)
        {
            void ShutdownOnUiThread()
            {
                onBeforeQuit?.Invoke();
                _desktop.Shutdown(exitCode);
            }

            // Always post asynchronously so shutdown never runs re-entrantly inside a mstscax COM callback.
            Dispatcher.UIThread.Post(ShutdownOnUiThread);
        }
    }

    private sealed class RailWorkerApplication(
        RailWorkerOptions options,
        RollingDiagnosticLogger logger,
        string compactDisplaySummary,
        long processStartTimestamp) : Application
    {
        private readonly RailWorkerOptions _options = options;
        private readonly RollingDiagnosticLogger _logger = logger;
        private readonly string _compactDisplaySummary = compactDisplaySummary;
        private readonly long _processStartTimestamp = processStartTimestamp;

        public override void Initialize()
        {
            // SimpleTheme supplies the default Window ControlTemplate (PART_ContentPresenter)
            // required for Full-Desktop template editing windows to realize RdpClientView.
            Styles.Add(new SimpleTheme());
        }

        public override void OnFrameworkInitializationCompleted()
        {
            AvaloniaDiagnosticsBridge.AttachDispatcherUnhandledHandler(_logger);

            if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            {
                desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                var staDispatcher = new AvaloniaStaDispatcher(desktop);
                var coordinator = new RailWorkerSessionCoordinator(
                    _options,
                    staDispatcher,
                    _logger,
                    _compactDisplaySummary,
                    _processStartTimestamp);
                desktop.Exit += (_, _) => coordinator.Dispose();

                _ = coordinator.RunAsync();
            }

            base.OnFrameworkInitializationCompleted();
        }
    }

    private sealed class RailWorkerSessionCoordinator : IDisposable
    {
        private const int ConnectTimeoutMs = 15_000;

        private readonly RailWorkerOptions _options;
        private readonly IRailStaDispatcher _staDispatcher;
        private readonly RollingDiagnosticLogger _logger;
        private readonly string _compactDisplaySummary;
        private readonly RailSessionManager _railManager;
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private readonly SemaphoreSlim _launchGate = new(1, 1);
        private readonly CancellationTokenSource _sessionCts = new();
        private readonly CancellationTokenSource _pipeReadCts = new();
        private readonly TaskCompletionSource<bool> _initCompletedTcs =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        private NamedPipeClientStream? _pipe;
        private RunningSandboxInfo? _sandbox;
        private DeviceRedirectionSettings _redirection = new();
        private int _initSucceeded;
        private int _disconnectRequested;
        private int _pipeClosed;
        private int _shutdownRequested;
        private bool _disposed;

        public RailWorkerSessionCoordinator(
            RailWorkerOptions options,
            IRailStaDispatcher staDispatcher,
            RollingDiagnosticLogger logger,
            string compactDisplaySummary,
            long processStartTimestamp)
        {
            _options = options;
            _staDispatcher = staDispatcher;
            _logger = logger;
            _compactDisplaySummary = compactDisplaySummary;
            _railManager = new RailSessionManager(staDispatcher, logger, processStartTimestamp);

            _railManager.WindowCountChanged += OnRailWindowCountChanged;
            _railManager.SessionError += OnRailSessionError;
            _railManager.SessionDisconnected += OnRailSessionDisconnected;
        }

        public async Task RunAsync()
        {
            try
            {
                _pipe = new NamedPipeClientStream(
                    ".",
                    _options.PipeName,
                    PipeDirection.InOut,
                    PipeOptions.Asynchronous,
                    TokenImpersonationLevel.Identification);

                await _pipe.ConnectAsync(ConnectTimeoutMs, _sessionCts.Token).ConfigureAwait(false);

                if (_options.ParentProcessId is int parentPid)
                {
                    _ = MonitorParentProcessAsync(parentPid);
                }

                await ReadCommandsLoopAsync().ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                if (Volatile.Read(ref _initSucceeded) == 0 || Volatile.Read(ref _disconnectRequested) != 0)
                {
                    RequestShutdown(0);
                }
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException)
            {
                _logger.Error("WorkerPipe", $"Worker pipe connection/run failed for sandbox='{_options.SandboxId}' ({_compactDisplaySummary}).", ex);
                if (Volatile.Read(ref _initSucceeded) == 0 || Volatile.Read(ref _disconnectRequested) != 0)
                {
                    RequestShutdown(1);
                }
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _railManager.WindowCountChanged -= OnRailWindowCountChanged;
            _railManager.SessionError -= OnRailSessionError;
            _railManager.SessionDisconnected -= OnRailSessionDisconnected;

            _pipeReadCts.Cancel();
            _sessionCts.Cancel();
            _initCompletedTcs.TrySetResult(false);

            ClosePipe();
            _railManager.Dispose();

            if (_writeLock.Wait(200))
            {
                _writeLock.Dispose();
            }

            if (_launchGate.Wait(200))
            {
                _launchGate.Dispose();
            }

            _pipeReadCts.Dispose();
            _sessionCts.Dispose();
        }

        private async Task ReadCommandsLoopAsync()
        {
            NamedPipeClientStream? pipe = _pipe;
            if (pipe is null)
            {
                RequestShutdown(1);
                return;
            }

            try
            {
                while (!_pipeReadCts.IsCancellationRequested && pipe.IsConnected)
                {
                    RailWorkerCommand? command = await IpcFraming.ReceiveAsync(
                        pipe,
                        RailWorkerJsonContext.Default.RailWorkerCommand,
                        _pipeReadCts.Token).ConfigureAwait(false);

                    if (command is null)
                    {
                        break;
                    }

                    if (string.Equals(command.Kind, RailWorkerCommandKinds.Init, StringComparison.OrdinalIgnoreCase))
                    {
                        _ = HandleInitCommandAsync(command);
                    }
                    else if (string.Equals(command.Kind, RailWorkerCommandKinds.Launch, StringComparison.OrdinalIgnoreCase))
                    {
                        _ = HandleLaunchCommandAsync(command);
                    }
                    else if (string.Equals(command.Kind, RailWorkerCommandKinds.UpdateBorder, StringComparison.OrdinalIgnoreCase))
                    {
                        HandleUpdateBorderCommand(command);
                    }
                    else if (string.Equals(command.Kind, RailWorkerCommandKinds.FocusWindows, StringComparison.OrdinalIgnoreCase))
                    {
                        _ = HandleFocusWindowsCommandAsync(command);
                    }
                    else if (string.Equals(command.Kind, RailWorkerCommandKinds.SetLogLevel, StringComparison.OrdinalIgnoreCase))
                    {
                        HandleSetLogLevelCommand(command);
                    }
                    else if (string.Equals(command.Kind, RailWorkerCommandKinds.Disconnect, StringComparison.OrdinalIgnoreCase))
                    {
                        await HandleDisconnectCommandAsync(command).ConfigureAwait(false);
                        return;
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or JsonException or InvalidDataException)
            {
                _logger.Warning("WorkerPipe", $"Worker control pipe loop ended with exception for sandbox='{_options.SandboxId}'.", ex);
            }

            ClosePipe();

            // If the main UI exited while sandbox apps are open (after Init succeeded),
            // keep the RAIL session alive cleanly until RDP itself disconnects.
            if (Volatile.Read(ref _disconnectRequested) != 0 || Volatile.Read(ref _initSucceeded) == 0)
            {
                RequestShutdown(0);
            }
        }

        private async Task HandleInitCommandAsync(RailWorkerCommand command)
        {
            if (command.DebugLoggingEnabled is bool debugEnabled)
            {
                _logger.SetDebugEnabled(debugEnabled);
            }

            if (!string.IsNullOrWhiteSpace(command.UiLanguage))
            {
                SandvisorLocalizer.SetLanguage(command.UiLanguage);
            }

            if (command.Sandbox is null)
            {
                _logger.Error("WorkerInit", $"Init command missing Sandbox payload for sandbox='{_options.SandboxId}' ({_compactDisplaySummary}).");
                _initCompletedTcs.TrySetResult(false);
                await TrySendEventAsync(new RailWorkerEvent(
                    RailWorkerEventKinds.CommandResult,
                    _options.SandboxId,
                    CommandId: command.CommandId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("RailErr.WorkerStartFailed"))).ConfigureAwait(false);
                RequestShutdown(1);
                return;
            }

            if (command.Sandbox.UseFullDesktopRdp && !_options.FullDesktop)
            {
                _logger.Error(
                    "WorkerInit",
                    $"Rejected full-desktop Init payload on headless RAIL worker for sandbox='{_options.SandboxId}'.");
                _initCompletedTcs.TrySetResult(false);
                await TrySendEventAsync(new RailWorkerEvent(
                    RailWorkerEventKinds.CommandResult,
                    _options.SandboxId,
                    CommandId: command.CommandId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("RailErr.WorkerStartFailed"))).ConfigureAwait(false);
                RequestShutdown(1);
                return;
            }

            _sandbox = command.Sandbox;
            _redirection = command.Redirection ?? new DeviceRedirectionSettings();

            _logger.Debug(
                "WorkerInit",
                $"Initializing RAIL session sandbox='{_sandbox.SandboxId}' port={_sandbox.LocalRdpTunnelPort} fullDesktop={_sandbox.UseFullDesktopRdp} exe='{command.Launch?.ExecutablePath}' file='{command.Launch?.FilePath}'.");

            try
            {
                await _railManager.ConnectAndLaunchAsync(
                    _sandbox,
                    _redirection,
                    command.Launch?.ExecutablePath,
                    command.Launch?.FilePath,
                    command.Launch?.WorkingDirectory,
                    command.Launch?.Arguments,
                    command.GracePeriodSeconds,
                    startInBackground: command.StartInBackground,
                    _sessionCts.Token).ConfigureAwait(false);

                Volatile.Write(ref _initSucceeded, 1);
                _initCompletedTcs.TrySetResult(true);
                _logger.Info("WorkerInit", $"RAIL session initialized for sandbox='{_sandbox.SandboxId}'.");

                await TrySendEventAsync(new RailWorkerEvent(
                    RailWorkerEventKinds.CommandResult,
                    _options.SandboxId,
                    CommandId: command.CommandId,
                    Success: true)).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _logger.Error(
                    "WorkerInit",
                    $"RAIL session Init failed for sandbox='{_options.SandboxId}' ({_compactDisplaySummary}).",
                    ex);
                _initCompletedTcs.TrySetResult(false);
                await TrySendEventAsync(new RailWorkerEvent(
                    RailWorkerEventKinds.CommandResult,
                    _options.SandboxId,
                    CommandId: command.CommandId,
                    Success: false,
                    ErrorMessage: ex.Message)).ConfigureAwait(false);
                RequestShutdown(1);
            }
        }

        private async Task HandleLaunchCommandAsync(RailWorkerCommand command)
        {
            if (command.DebugLoggingEnabled is bool debugEnabled)
            {
                _logger.SetDebugEnabled(debugEnabled);
            }

            if (!string.IsNullOrWhiteSpace(command.UiLanguage))
            {
                SandvisorLocalizer.SetLanguage(command.UiLanguage);
            }

            try
            {
                bool initialized = await _initCompletedTcs.Task.WaitAsync(_sessionCts.Token).ConfigureAwait(false);
                if (!initialized || _sandbox is null)
                {
                    _logger.Warning("WorkerLaunch", $"Rejected Launch command; session inactive for sandbox='{_options.SandboxId}'.");
                    await TrySendEventAsync(new RailWorkerEvent(
                        RailWorkerEventKinds.CommandResult,
                        _options.SandboxId,
                        CommandId: command.CommandId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("RailErr.SessionNotActive"))).ConfigureAwait(false);
                    return;
                }

                await _launchGate.WaitAsync(_sessionCts.Token).ConfigureAwait(false);
                try
                {
                    RunningSandboxInfo targetSandbox = command.Sandbox ?? _sandbox;
                    DeviceRedirectionSettings redirection = command.Redirection ?? _redirection;
                    _logger.Debug(
                        "WorkerLaunch",
                        $"Launching guest target sandbox='{targetSandbox.SandboxId}' exe='{command.Launch?.ExecutablePath}' file='{command.Launch?.FilePath}'.");
                    await _railManager.ConnectAndLaunchAsync(
                        targetSandbox,
                        redirection,
                        command.Launch?.ExecutablePath,
                        command.Launch?.FilePath,
                        command.Launch?.WorkingDirectory,
                        command.Launch?.Arguments,
                        command.GracePeriodSeconds,
                        startInBackground: command.StartInBackground,
                        _sessionCts.Token).ConfigureAwait(false);
                }
                finally
                {
                    _launchGate.Release();
                }

                await TrySendEventAsync(new RailWorkerEvent(
                    RailWorkerEventKinds.CommandResult,
                    _options.SandboxId,
                    CommandId: command.CommandId,
                    Success: true)).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _logger.Error("WorkerLaunch", $"Guest Launch command failed for sandbox='{_options.SandboxId}' ({_compactDisplaySummary}).", ex);
                await TrySendEventAsync(new RailWorkerEvent(
                    RailWorkerEventKinds.CommandResult,
                    _options.SandboxId,
                    CommandId: command.CommandId,
                    Success: false,
                    ErrorMessage: ex.Message)).ConfigureAwait(false);
            }
        }

        private void HandleUpdateBorderCommand(RailWorkerCommand command)
        {
            if (string.IsNullOrWhiteSpace(command.BorderAccentHex))
            {
                return;
            }

            _railManager.UpdateBorderColor(
                _options.SandboxId,
                command.BorderAccentHex,
                command.SandboxLabel);
        }

        private async Task HandleFocusWindowsCommandAsync(RailWorkerCommand command)
        {
            bool focused = false;
            try
            {
                focused = await _railManager
                    .FocusSandboxWindowsAsync(_options.SandboxId, _sessionCts.Token)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _logger.Debug("WorkerFocus", $"FocusWindows failed for sandbox='{_options.SandboxId}': {ex.Message}");
            }

            await TrySendEventAsync(new RailWorkerEvent(
                RailWorkerEventKinds.CommandResult,
                _options.SandboxId,
                CommandId: command.CommandId,
                Success: focused)).ConfigureAwait(false);
        }

        private void HandleSetLogLevelCommand(RailWorkerCommand command)
        {
            if (command.DebugLoggingEnabled is bool debugEnabled)
            {
                _logger.SetDebugEnabled(debugEnabled);
                _logger.Info("Worker", $"Runtime debug logging updated: enabled={debugEnabled}.");
            }
        }

        private async Task HandleDisconnectCommandAsync(RailWorkerCommand command)
        {
            Volatile.Write(ref _disconnectRequested, 1);
            _logger.Info("Worker", $"Disconnect requested for sandbox='{_options.SandboxId}'.");
            _sessionCts.Cancel();

            try
            {
                await _railManager.DisconnectSandboxAsync(_options.SandboxId).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is ObjectDisposedException or TaskCanceledException)
            {
            }

            await TrySendEventAsync(new RailWorkerEvent(
                RailWorkerEventKinds.CommandResult,
                _options.SandboxId,
                CommandId: command.CommandId,
                Success: true)).ConfigureAwait(false);

            RequestShutdown(0);
        }

        private async Task MonitorParentProcessAsync(int parentProcessId)
        {
            try
            {
                using Process parentProcess = Process.GetProcessById(parentProcessId);
                await parentProcess.WaitForExitAsync(_sessionCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
            {
                // Parent process has already exited.
            }

            // If the parent UI disappeared before RAIL finished initializing, exit immediately
            // so no orphan worker lingers; if apps are already running, keep running until RDP disconnects.
            if (Volatile.Read(ref _initSucceeded) == 0)
            {
                _sessionCts.Cancel();
                RequestShutdown(0);
            }
        }

        private void OnRailWindowCountChanged(string sandboxId, int count)
        {
            _ = TrySendEventAsync(new RailWorkerEvent(
                RailWorkerEventKinds.WindowCountChanged,
                sandboxId,
                WindowCount: count));
        }

        private void OnRailSessionError(string sandboxId, string message)
        {
            _logger.Error("RailSession", $"Session error sandbox='{sandboxId}' ({_compactDisplaySummary}): {message}");
            _ = TrySendEventAsync(new RailWorkerEvent(
                RailWorkerEventKinds.SessionError,
                sandboxId,
                Success: false,
                ErrorMessage: message));
        }

        private void OnRailSessionDisconnected(string sandboxId, int disconnectReason, int extendedDisconnectReason)
        {
            bool unexpected = RailSessionManager.IsUnexpectedDisconnectReason(disconnectReason, extendedDisconnectReason);
            if (unexpected)
            {
                _logger.Warning(
                    "RailSession",
                    $"Session disconnected unexpectedly sandbox='{sandboxId}' reason={disconnectReason} extended={extendedDisconnectReason} ({_compactDisplaySummary}).");
            }
            else
            {
                _logger.Info(
                    "RailSession",
                    $"Session disconnected sandbox='{sandboxId}' reason={disconnectReason} extended={extendedDisconnectReason}.");
            }

            _ = HandleSessionDisconnectedAsync(sandboxId, disconnectReason, extendedDisconnectReason);
        }

        private async Task HandleSessionDisconnectedAsync(string sandboxId, int disconnectReason, int extendedDisconnectReason)
        {
            // If disconnect occurred during Init, let HandleInitCommandAsync send its specific
            // CommandResult error message and perform shutdown before closing the pipe.
            if (Volatile.Read(ref _initSucceeded) == 0)
            {
                return;
            }

            await TrySendEventAsync(new RailWorkerEvent(
                RailWorkerEventKinds.SessionDisconnected,
                sandboxId,
                DisconnectReason: disconnectReason,
                ExtendedDisconnectReason: extendedDisconnectReason)).ConfigureAwait(false);

            RequestShutdown(0);
        }

        private async Task TrySendEventAsync(RailWorkerEvent workerEvent)
        {
            if (Volatile.Read(ref _pipeClosed) != 0 || _disposed)
            {
                return;
            }

            NamedPipeClientStream? pipe = _pipe;
            if (pipe is null || !pipe.IsConnected)
            {
                return;
            }

            try
            {
                using var sendTimeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                await _writeLock.WaitAsync(sendTimeoutCts.Token).ConfigureAwait(false);
                try
                {
                    if (Volatile.Read(ref _pipeClosed) != 0 || !pipe.IsConnected)
                    {
                        return;
                    }

                    await IpcFraming.SendAsync(
                        pipe,
                        workerEvent,
                        RailWorkerJsonContext.Default.RailWorkerEvent,
                        sendTimeoutCts.Token).ConfigureAwait(false);
                }
                finally
                {
                    _writeLock.Release();
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
                ClosePipe();
            }
        }

        private void ClosePipe()
        {
            if (Interlocked.Exchange(ref _pipeClosed, 1) != 0)
            {
                return;
            }

            NamedPipeClientStream? pipe = Interlocked.Exchange(ref _pipe, null);
            pipe?.Dispose();
        }

        private void RequestShutdown(int exitCode)
        {
            if (Interlocked.Exchange(ref _shutdownRequested, 1) != 0)
            {
                return;
            }

            _pipeReadCts.Cancel();
            _sessionCts.Cancel();
            ClosePipe();

            _staDispatcher.RequestShutdown(exitCode, _railManager.Dispose);
        }
    }
}
