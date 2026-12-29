using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.Rail;

/// <summary>
/// Controls isolated per-sandbox RAIL worker processes (<c>Sandvisor.App.exe --rail-worker</c>)
/// over per-user SID-authenticated Named Pipes so the main Sandvisor UI process never loads
/// <c>mstscax.dll</c> or <c>Devolutions.MsRdpEx</c> in-process.
/// </summary>
public sealed class OutOfProcessRailController : IRailSessionController
{
    private const string WorkerPipePrefix = "Sandvisor.RailWorker.v1.";
    private const string EphemeralSandboxPrefix = "eph-";
    private const int DefaultGracePeriodSeconds = 30;
    private static readonly TimeSpan s_workerConnectTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan s_disconnectCommandTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_disconnectExitTimeout = TimeSpan.FromSeconds(3);

    private readonly string? _workerExecutableOverride;
    private readonly ConcurrentDictionary<string, WorkerSession> _workers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _sandboxGates = new(StringComparer.OrdinalIgnoreCase);
    private int _debugLoggingEnabled;
    private bool _disposed;

    public event Action<string, int>? WindowCountChanged;

    public event Action<string, string>? SessionError;

    public event Action<string, int, int>? SessionDisconnected;

    public OutOfProcessRailController(string? workerExecutablePath = null)
    {
        _workerExecutableOverride = workerExecutablePath;
    }

    public static string BuildWorkerPipeName()
    {
        return $"{WorkerPipePrefix}{Guid.NewGuid():N}";
    }

    public bool IsWorkerProcessForSandbox(string sandboxId, int processId)
    {
        if (_disposed || processId <= 0 || string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        return _workers.TryGetValue(sandboxId, out WorkerSession? session)
            && session.IsAlive
            && session.ProcessId == processId;
    }

    public Task ConnectAndLaunchAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        string? guestExecutablePath,
        string? guestFilePath,
        string? guestWorkingDirectory,
        string? arguments,
        CancellationToken cancellationToken = default)
    {
        return ConnectAndLaunchAsync(
            sandbox,
            redirection,
            guestExecutablePath,
            guestFilePath,
            guestWorkingDirectory,
            arguments,
            DefaultGracePeriodSeconds,
            cancellationToken);
    }

    public Task ConnectAndLaunchAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        string? guestExecutablePath,
        string? guestFilePath,
        string? guestWorkingDirectory,
        string? arguments,
        int gracePeriodSeconds,
        CancellationToken cancellationToken = default)
    {
        return ConnectAndLaunchAsync(
            sandbox,
            redirection,
            guestExecutablePath,
            guestFilePath,
            guestWorkingDirectory,
            arguments,
            gracePeriodSeconds,
            startInBackground: false,
            cancellationToken);
    }

    public async Task ConnectAndLaunchAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        string? guestExecutablePath,
        string? guestFilePath,
        string? guestWorkingDirectory,
        string? arguments,
        int gracePeriodSeconds,
        bool startInBackground,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(sandbox);
        ArgumentNullException.ThrowIfNull(redirection);

        DeviceRedirectionSettings effectiveRedirection = sandbox.EffectiveRedirection ?? redirection;
        int effectiveGraceSeconds = Math.Max(0, gracePeriodSeconds);
        GuestLaunchDescriptor? launch = CreateLaunchDescriptor(
            guestExecutablePath,
            guestFilePath,
            guestWorkingDirectory,
            arguments);

        SemaphoreSlim gate = _sandboxGates.GetOrAdd(sandbox.SandboxId, static _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (_workers.TryGetValue(sandbox.SandboxId, out WorkerSession? existing))
            {
                bool sameVmInstance = string.Equals(
                    existing.ComputeSystemId,
                    sandbox.ComputeSystemId,
                    StringComparison.OrdinalIgnoreCase);

                if (existing.IsAlive && sameVmInstance)
                {
                    if (launch is null && !startInBackground)
                    {
                        return;
                    }

                    try
                    {
                        AppDiagnostics.Debug(
                            "RailController",
                            $"Sending Launch command to live RAIL worker sandbox='{sandbox.SandboxId}' exe='{launch?.ExecutablePath}' file='{launch?.FilePath}' background={startInBackground}.");

                        var launchCommand = new RailWorkerCommand(
                            CommandId: Guid.NewGuid().ToString("N"),
                            Kind: RailWorkerCommandKinds.Launch,
                            Sandbox: sandbox,
                            Redirection: effectiveRedirection,
                            Launch: launch,
                            GracePeriodSeconds: effectiveGraceSeconds,
                            UiLanguage: SandvisorLocalizer.EffectiveLanguage,
                            DebugLoggingEnabled: Volatile.Read(ref _debugLoggingEnabled) != 0,
                            StartInBackground: startInBackground);

                        RailWorkerEvent launchResult = await existing
                            .SendCommandAndWaitAsync(launchCommand, cancellationToken)
                            .ConfigureAwait(false);

                        if (!launchResult.Success)
                        {
                            string message = launchResult.ErrorMessage
                                ?? SandvisorLocalizer.Format("RailErr.RemoteAppLaunchFailed", sandbox.Name, "error");
                            AppDiagnostics.Warning("RailController", $"Launch command failed for sandbox='{sandbox.SandboxId}': {message}");
                            throw new InvalidOperationException(message);
                        }

                        AppDiagnostics.Debug("RailController", $"Launch command succeeded for sandbox='{sandbox.SandboxId}'.");
                        return;
                    }
                    catch (IOException ex)
                    {
                        AppDiagnostics.Warning("RailController", $"Live RAIL worker pipe I/O failed during Launch for sandbox='{sandbox.SandboxId}'; respawning worker.", ex);
                        // Worker exited between check and send; clean up and respawn below.
                    }
                    catch (ObjectDisposedException ex)
                    {
                        AppDiagnostics.Debug("RailController", $"Live RAIL worker disposed during Launch for sandbox='{sandbox.SandboxId}': {ex.Message}");
                    }
                }

                RemoveWorkerIfCurrent(sandbox.SandboxId, existing);
                await existing.TerminateAndDisposeAsync().ConfigureAwait(false);
            }

            WorkerSession created = await SpawnAndInitializeWorkerAsync(
                sandbox,
                effectiveRedirection,
                launch,
                effectiveGraceSeconds,
                startInBackground,
                cancellationToken).ConfigureAwait(false);

            _workers[sandbox.SandboxId] = created;
        }
        finally
        {
            gate.Release();
            if (!_workers.ContainsKey(sandbox.SandboxId))
            {
                TryEvictEphemeralGate(sandbox.SandboxId, gate);
            }
        }
    }

    public async Task DisconnectSandboxAsync(string sandboxId)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        AppDiagnostics.Debug("RailController", $"Disconnecting RAIL worker for sandbox='{sandboxId}'.");

        if (!_sandboxGates.TryGetValue(sandboxId, out SemaphoreSlim? gate))
        {
            if (_workers.TryRemove(sandboxId, out WorkerSession? untracked))
            {
                await untracked.DisconnectAndDisposeAsync().ConfigureAwait(false);
            }

            return;
        }

        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_workers.TryRemove(sandboxId, out WorkerSession? session))
            {
                await session.DisconnectAndDisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            gate.Release();
            if (!_workers.ContainsKey(sandboxId))
            {
                TryEvictEphemeralGate(sandboxId, gate);
            }
        }
    }

    public void SetDebugLoggingEnabled(bool enabled)
    {
        int nextValue = enabled ? 1 : 0;
        int previousValue = Interlocked.Exchange(ref _debugLoggingEnabled, nextValue);
        if (previousValue == nextValue || _disposed)
        {
            return;
        }

        AppDiagnostics.Info("RailController", $"RAIL debug logging {(enabled ? "enabled" : "disabled")}; broadcasting to {_workers.Count} live worker(s).");

        foreach (WorkerSession session in _workers.Values)
        {
            if (session.IsAlive)
            {
                var command = new RailWorkerCommand(
                    CommandId: Guid.NewGuid().ToString("N"),
                    Kind: RailWorkerCommandKinds.SetLogLevel,
                    DebugLoggingEnabled: enabled);
                _ = session.TrySendOneWayAsync(command);
            }
        }
    }

    public void UpdateBorderColor(string sandboxId, string accentColorHex, string? sandboxLabel = null)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId) || string.IsNullOrWhiteSpace(accentColorHex))
        {
            return;
        }

        if (_workers.TryGetValue(sandboxId, out WorkerSession? session) && session.IsAlive)
        {
            var command = new RailWorkerCommand(
                CommandId: Guid.NewGuid().ToString("N"),
                Kind: RailWorkerCommandKinds.UpdateBorder,
                BorderAccentHex: accentColorHex,
                SandboxLabel: sandboxLabel);
            _ = session.TrySendOneWayAsync(command);
        }
    }

    public async Task<bool> FocusSandboxWindowsAsync(string sandboxId, CancellationToken cancellationToken = default)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        if (!_workers.TryGetValue(sandboxId, out WorkerSession? session) || !session.IsAlive)
        {
            return false;
        }

        if (session.ProcessId > 0)
        {
            _ = ForegroundWindowHelper.TryAllowSetForegroundWindow(session.ProcessId);
        }

        try
        {
            var command = new RailWorkerCommand(
                CommandId: Guid.NewGuid().ToString("N"),
                Kind: RailWorkerCommandKinds.FocusWindows);
            RailWorkerEvent result = await session
                .SendCommandAndWaitAsync(command, cancellationToken)
                .ConfigureAwait(false);
            return result.Success;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or TimeoutException)
        {
            return false;
        }
    }

    public bool HasActiveSessions
    {
        get
        {
            if (_disposed)
            {
                return false;
            }

            foreach (WorkerSession session in _workers.Values)
            {
                if (session.IsAlive)
                {
                    return true;
                }
            }

            return false;
        }
    }

    public Dictionary<string, int> GetWorkerProcessIdsBySandboxSnapshot()
    {
        var pids = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        if (_disposed)
        {
            return pids;
        }

        foreach (KeyValuePair<string, WorkerSession> entry in _workers)
        {
            if (entry.Value.IsAlive && entry.Value.ProcessId > 0)
            {
                pids[entry.Key] = entry.Value.ProcessId;
            }
        }

        return pids;
    }

    public Dictionary<string, int> GetTrackedWindowCountsSnapshot()
    {
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        if (_disposed)
        {
            return counts;
        }

        foreach (KeyValuePair<string, WorkerSession> pair in _workers)
        {
            if (pair.Value.IsAlive)
            {
                counts[pair.Key] = pair.Value.TrackedWindowCount;
            }
        }

        return counts;
    }

    public int GetTrackedWindowCount(string sandboxId)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return 0;
        }

        return _workers.TryGetValue(sandboxId, out WorkerSession? session) && session.IsAlive
            ? session.TrackedWindowCount
            : 0;
    }

    public Task ReconcileRunningSandboxesAsync(IReadOnlySet<string> activeSandboxIds)
    {
        return ReconcileRunningSandboxesAsync(activeSandboxIds, includeMaintenance: true);
    }

    public async Task ReconcileRunningSandboxesAsync(IReadOnlySet<string> activeSandboxIds, bool includeMaintenance)
    {
        if (_disposed)
        {
            return;
        }

        List<string>? staleIds = null;
        foreach (string sandboxId in _workers.Keys)
        {
            if (!includeMaintenance && sandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!activeSandboxIds.Contains(sandboxId))
            {
                staleIds ??= [];
                staleIds.Add(sandboxId);
            }
        }

        if (staleIds is null)
        {
            return;
        }

        for (int i = 0; i < staleIds.Count; i++)
        {
            await DisconnectSandboxAsync(staleIds[i]).ConfigureAwait(false);
        }
    }

    public async Task ReconcileRunningSandboxesAsync(
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        bool includeMaintenance,
        bool hasRestartingTemplateMaintenance = false,
        bool hasActiveTemplateMaintenance = false)
    {
        if (_disposed)
        {
            return;
        }

        var byId = new Dictionary<string, RunningSandboxInfo>(runningSandboxes.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            byId[runningSandboxes[i].SandboxId] = runningSandboxes[i];
        }

        List<string>? staleIds = null;
        foreach (KeyValuePair<string, WorkerSession> entry in _workers)
        {
            string sandboxId = entry.Key;
            WorkerSession worker = entry.Value;
            if (!includeMaintenance && sandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase))
            {
                if (hasRestartingTemplateMaintenance)
                {
                    staleIds ??= [];
                    staleIds.Add(sandboxId);
                }

                continue;
            }

            if (!byId.TryGetValue(sandboxId, out RunningSandboxInfo? current)
                || current.State == SandboxInstanceState.Restarting
                || !string.Equals(worker.ComputeSystemId, current.ComputeSystemId, StringComparison.OrdinalIgnoreCase))
            {
                staleIds ??= [];
                staleIds.Add(sandboxId);
            }
        }

        if (staleIds is null)
        {
            return;
        }

        for (int i = 0; i < staleIds.Count; i++)
        {
            await DisconnectSandboxAsync(staleIds[i]).ConfigureAwait(false);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        foreach (string sandboxId in _workers.Keys.ToArray())
        {
            if (_workers.TryRemove(sandboxId, out WorkerSession? session))
            {
                // Detach pipes without killing active workers so open sandbox apps remain
                // usable if the user closes the Sandvisor dashboard window.
                session.DetachAndDispose();
            }
        }

        _sandboxGates.Clear();
    }

    private async Task<WorkerSession> SpawnAndInitializeWorkerAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        GuestLaunchDescriptor? launch,
        int gracePeriodSeconds,
        bool startInBackground,
        CancellationToken cancellationToken)
    {
        string workerExePath = ResolveWorkerExecutablePath();
        string pipeName = BuildWorkerPipeName();
        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());

        NamedPipeServerStream serverPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            pipeName,
            currentUserSid,
            maxNumberOfServerInstances: 1);

        Process? process = null;
        WorkerSession? session = null;
        bool debugLogging = Volatile.Read(ref _debugLoggingEnabled) != 0;
        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = workerExePath,
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = AppContext.BaseDirectory,
            };

            startInfo.ArgumentList.Add(RailWorkerHost.WorkerFlag);
            startInfo.ArgumentList.Add(RailWorkerHost.SandboxIdFlag);
            startInfo.ArgumentList.Add(sandbox.SandboxId);
            startInfo.ArgumentList.Add(RailWorkerHost.PipeFlag);
            startInfo.ArgumentList.Add(pipeName);
            startInfo.ArgumentList.Add(RailWorkerHost.ParentPidFlag);
            startInfo.ArgumentList.Add(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
            if (sandbox.UseFullDesktopRdp)
            {
                startInfo.ArgumentList.Add(RailWorkerHost.FullDesktopFlag);
            }

            string? msRdpExLogPath = null;
            if (debugLogging)
            {
                startInfo.ArgumentList.Add(RailWorkerHost.DebugFlag);

                string userLogsDir = DiagnosticLogPaths.GetUserLogsDirectory();
                try
                {
                    Directory.CreateDirectory(userLogsDir);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    AppDiagnostics.Warning("RailController", $"Unable to create user logs directory '{userLogsDir}'.", ex);
                }

                RollingDiagnosticLogger.PrunePrefixFiles(userLogsDir, "msrdpex", 8);
                string sandboxToken = DiagnosticLogPaths.SanitizeFileToken(sandbox.SandboxId, "sandbox");
                string stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
                msRdpExLogPath = Path.Combine(userLogsDir, $"msrdpex-{sandboxToken}-{stamp}.log");

                startInfo.Environment["MSRDPEX_LOG_ENABLED"] = "1";
                startInfo.Environment["MSRDPEX_LOG_LEVEL"] = "DEBUG";
                startInfo.Environment["MSRDPEX_LOG_FILE_PATH"] = msRdpExLogPath;
            }

            process = Process.Start(startInfo)
                ?? throw new InvalidOperationException(SandvisorLocalizer.Get("RailErr.WorkerStartFailed"));

            AppDiagnostics.Debug(
                "RailController",
                $"Spawned RAIL worker pid={process.Id} sandbox='{sandbox.SandboxId}' fullDesktop={sandbox.UseFullDesktopRdp} debug={debugLogging} msRdpExLog='{msRdpExLogPath ?? "none"}'.");

            await WaitForWorkerConnectionAsync(serverPipe, process, sandbox.SandboxId, cancellationToken).ConfigureAwait(false);

            CallerIdentityInfo caller = PipeSecurityHelper.VerifyClientCaller(serverPipe, currentUserSid);
            if (caller.ProcessId != process.Id)
            {
                throw new UnauthorizedAccessException(
                    $"Rejected unexpected RAIL worker pipe caller PID {caller.ProcessId}; expected PID {process.Id}.");
            }

            AppDiagnostics.Debug("RailController", $"RAIL worker pipe connected and authenticated pid={process.Id} sandbox='{sandbox.SandboxId}'.");

            session = new WorkerSession(
                sandbox.SandboxId,
                sandbox.ComputeSystemId,
                process,
                serverPipe,
                OnWorkerWindowCountChanged,
                OnWorkerSessionError,
                OnWorkerDisconnected);

            // Ownership of serverPipe and process transferred to WorkerSession.
            serverPipe = null!;
            process = null;

            session.StartEventPump();

            var initCommand = new RailWorkerCommand(
                CommandId: Guid.NewGuid().ToString("N"),
                Kind: RailWorkerCommandKinds.Init,
                Sandbox: sandbox,
                Redirection: redirection,
                Launch: launch,
                GracePeriodSeconds: gracePeriodSeconds,
                UiLanguage: SandvisorLocalizer.EffectiveLanguage,
                DebugLoggingEnabled: debugLogging,
                StartInBackground: startInBackground);

            RailWorkerEvent initResult = await session
                .SendCommandAndWaitAsync(initCommand, cancellationToken)
                .ConfigureAwait(false);

            if (!initResult.Success)
            {
                throw new InvalidOperationException(
                    initResult.ErrorMessage ?? SandvisorLocalizer.Get("RailErr.WorkerStartFailed"));
            }

            AppDiagnostics.Info("RailController", $"RAIL worker initialized sandbox='{sandbox.SandboxId}' pid={session.ProcessId}.");
            return session;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("RailController", $"Failed to spawn/initialize RAIL worker for sandbox='{sandbox.SandboxId}'.", ex);
            if (session is not null)
            {
                await session.TerminateAndDisposeAsync().ConfigureAwait(false);
            }
            else
            {
                serverPipe?.Dispose();
                if (process is not null)
                {
                    TryKillProcess(process);
                    process.Dispose();
                }
            }

            if (ex is OperationCanceledException or InvalidOperationException or UnauthorizedAccessException)
            {
                throw;
            }

            throw new InvalidOperationException(SandvisorLocalizer.Get("RailErr.WorkerStartFailed"), ex);
        }
    }

    private static async Task WaitForWorkerConnectionAsync(
        NamedPipeServerStream serverPipe,
        Process workerProcess,
        string sandboxId,
        CancellationToken cancellationToken)
    {
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectCts.CancelAfter(s_workerConnectTimeout);

        Task connectTask = serverPipe.WaitForConnectionAsync(connectCts.Token);
        Task exitTask = workerProcess.WaitForExitAsync(connectCts.Token);

        Task completed = await Task.WhenAny(connectTask, exitTask).ConfigureAwait(false);
        if (ReferenceEquals(completed, exitTask))
        {
            if (connectCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                AppDiagnostics.Error("RailController", $"Timed out waiting for RAIL worker pipe connection sandbox='{sandboxId}' pid={workerProcess.Id}.");
                throw new InvalidOperationException(SandvisorLocalizer.Get("RailErr.WorkerTimeout"));
            }

            int? exitCode = null;
            try
            {
                if (workerProcess.HasExited)
                {
                    exitCode = workerProcess.ExitCode;
                }
            }
            catch (InvalidOperationException)
            {
            }

            AppDiagnostics.Error("RailController", $"RAIL worker exited before connecting sandbox='{sandboxId}' pid={workerProcess.Id} exitCode={exitCode?.ToString(CultureInfo.InvariantCulture) ?? "unknown"}.");
            connectCts.Cancel();
            throw new InvalidOperationException(SandvisorLocalizer.Get("RailErr.WorkerExitedEarly"));
        }

        try
        {
            await connectTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            AppDiagnostics.Error("RailController", $"Timed out awaiting RAIL worker pipe handshake sandbox='{sandboxId}' pid={workerProcess.Id}.");
            throw new InvalidOperationException(SandvisorLocalizer.Get("RailErr.WorkerTimeout"));
        }
    }

    private string ResolveWorkerExecutablePath()
    {
        string? candidate = _workerExecutableOverride ?? Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(candidate) || !File.Exists(candidate))
        {
            throw new InvalidOperationException(SandvisorLocalizer.Get("RailErr.WorkerStartFailed"));
        }

        return candidate;
    }

    private static GuestLaunchDescriptor? CreateLaunchDescriptor(
        string? guestExecutablePath,
        string? guestFilePath,
        string? guestWorkingDirectory,
        string? arguments)
    {
        if (string.IsNullOrWhiteSpace(guestExecutablePath) && string.IsNullOrWhiteSpace(guestFilePath))
        {
            return null;
        }

        return new GuestLaunchDescriptor(
            ExecutablePath: guestExecutablePath,
            FilePath: guestFilePath,
            WorkingDirectory: guestWorkingDirectory,
            Arguments: arguments);
    }

    private void RemoveWorkerIfCurrent(string sandboxId, WorkerSession session)
    {
        if (_workers.TryGetValue(sandboxId, out WorkerSession? current) && ReferenceEquals(current, session))
        {
            _workers.TryRemove(new KeyValuePair<string, WorkerSession>(sandboxId, session));
        }
    }

    private void OnWorkerWindowCountChanged(string sandboxId, int count)
    {
        if (!_disposed)
        {
            WindowCountChanged?.Invoke(sandboxId, count);
        }
    }

    private void OnWorkerSessionError(string sandboxId, string message)
    {
        AppDiagnostics.Error("RailController", $"RAIL worker reported session error for sandbox='{sandboxId}': {message}");
        if (!_disposed)
        {
            SessionError?.Invoke(sandboxId, message);
        }
    }

    private void OnWorkerDisconnected(WorkerSession session, int disconnectReason, int extendedDisconnectReason)
    {
        bool unexpected = RailSessionManager.IsUnexpectedDisconnectReason(disconnectReason, extendedDisconnectReason);
        if (unexpected)
        {
            AppDiagnostics.Warning(
                "RailController",
                $"RAIL worker disconnected unexpectedly sandbox='{session.SandboxId}' pid={session.ProcessId} reason={disconnectReason} extended={extendedDisconnectReason}.");
        }
        else
        {
            AppDiagnostics.Info(
                "RailController",
                $"RAIL worker disconnected sandbox='{session.SandboxId}' pid={session.ProcessId} reason={disconnectReason} extended={extendedDisconnectReason}.");
        }

        RemoveWorkerIfCurrent(session.SandboxId, session);
        if (!_workers.ContainsKey(session.SandboxId)
            && _sandboxGates.TryGetValue(session.SandboxId, out SemaphoreSlim? gate)
            && gate.CurrentCount > 0)
        {
            TryEvictEphemeralGate(session.SandboxId, gate);
        }

        if (!_disposed)
        {
            SessionDisconnected?.Invoke(session.SandboxId, disconnectReason, extendedDisconnectReason);
        }
    }

    private void TryEvictEphemeralGate(string sandboxId, SemaphoreSlim expectedGate)
    {
        if (sandboxId.StartsWith(EphemeralSandboxPrefix, StringComparison.OrdinalIgnoreCase))
        {
            _sandboxGates.TryRemove(new KeyValuePair<string, SemaphoreSlim>(sandboxId, expectedGate));
        }
    }

    private static void TryKillProcess(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or ObjectDisposedException)
        {
        }
    }

    private sealed class WorkerSession : IDisposable
    {
        private readonly string _sandboxId;
        private readonly string _computeSystemId;
        private readonly Process _process;
        private readonly int _processId;
        private readonly NamedPipeServerStream _pipe;
        private readonly Action<string, int> _onWindowCountChanged;
        private readonly Action<string, string> _onSessionError;
        private readonly Action<WorkerSession, int, int> _onDisconnected;
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private readonly CancellationTokenSource _readCts = new();
        private readonly ConcurrentDictionary<string, TaskCompletionSource<RailWorkerEvent>> _pendingCommands =
            new(StringComparer.Ordinal);

        private const int StateActive = 0;
        private const int StateExternalTeardown = 1;
        private const int StateDisposed = 2;

        private Task _pumpTask = Task.CompletedTask;
        private int _trackedWindowCount;
        private int _disconnectNotified;
        private int _suppressDisconnectEvent;
        private int _lifecycleState;

        public WorkerSession(
            string sandboxId,
            string computeSystemId,
            Process process,
            NamedPipeServerStream pipe,
            Action<string, int> onWindowCountChanged,
            Action<string, string> onSessionError,
            Action<WorkerSession, int, int> onDisconnected)
        {
            _sandboxId = sandboxId;
            _computeSystemId = computeSystemId;
            _process = process;
            _processId = process.Id;
            _pipe = pipe;
            _onWindowCountChanged = onWindowCountChanged;
            _onSessionError = onSessionError;
            _onDisconnected = onDisconnected;
        }

        public string SandboxId => _sandboxId;

        public string ComputeSystemId => _computeSystemId;

        public int ProcessId => _processId;

        public int TrackedWindowCount => Volatile.Read(ref _trackedWindowCount);

        public bool IsAlive
        {
            get
            {
                if (Volatile.Read(ref _lifecycleState) == StateDisposed || !_pipe.IsConnected)
                {
                    return false;
                }

                try
                {
                    return !_process.HasExited;
                }
                catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
                {
                    return false;
                }
            }
        }

        public void StartEventPump()
        {
            _pumpTask = Task.Run(PumpEventsLoopAsync);
        }

        public async Task<RailWorkerEvent> SendCommandAndWaitAsync(
            RailWorkerCommand command,
            CancellationToken cancellationToken)
        {
            var tcs = new TaskCompletionSource<RailWorkerEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
            _pendingCommands[command.CommandId] = tcs;

            try
            {
                await SendFrameAsync(command, cancellationToken).ConfigureAwait(false);
                using CancellationTokenRegistration cancelReg = cancellationToken.Register(
                    static state => ((TaskCompletionSource<RailWorkerEvent>)state!).TrySetCanceled(),
                    tcs);
                return await tcs.Task.ConfigureAwait(false);
            }
            catch
            {
                _pendingCommands.TryRemove(command.CommandId, out _);
                throw;
            }
        }

        public async Task TrySendOneWayAsync(RailWorkerCommand command)
        {
            if (Volatile.Read(ref _lifecycleState) == StateDisposed)
            {
                return;
            }

            try
            {
                using var timeoutCts = new CancellationTokenSource(s_disconnectCommandTimeout);
                await SendFrameAsync(command, timeoutCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
            }
        }

        public async Task DisconnectAndDisposeAsync()
        {
            Volatile.Write(ref _suppressDisconnectEvent, 1);
            int priorState = Interlocked.CompareExchange(ref _lifecycleState, StateExternalTeardown, StateActive);
            if (priorState == StateDisposed)
            {
                return;
            }

            try
            {
                if (IsAlive)
                {
                    var disconnectCommand = new RailWorkerCommand(
                        CommandId: Guid.NewGuid().ToString("N"),
                        Kind: RailWorkerCommandKinds.Disconnect);
                    try
                    {
                        using var commandCts = new CancellationTokenSource(s_disconnectCommandTimeout);
                        _ = await SendCommandAndWaitAsync(disconnectCommand, commandCts.Token).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
                    {
                    }
                }

                try
                {
                    if (Volatile.Read(ref _lifecycleState) != StateDisposed && !_process.HasExited)
                    {
                        using var exitCts = new CancellationTokenSource(s_disconnectExitTimeout);
                        await _process.WaitForExitAsync(exitCts.Token).ConfigureAwait(false);
                    }
                }
                catch (Exception ex) when (ex is OperationCanceledException
                    or InvalidOperationException
                    or ObjectDisposedException
                    or Win32Exception
                    or COMException)
                {
                }
            }
            finally
            {
                await TerminateAndDisposeAsync().ConfigureAwait(false);
            }
        }

        public Task TerminateAndDisposeAsync()
        {
            Volatile.Write(ref _suppressDisconnectEvent, 1);
            int priorState = Interlocked.CompareExchange(ref _lifecycleState, StateExternalTeardown, StateActive);
            if (priorState != StateDisposed)
            {
                TryKillProcess(_process);
                DisposeCore(fromPumpLoop: false);
            }

            return Task.CompletedTask;
        }

        public void DetachAndDispose()
        {
            Volatile.Write(ref _suppressDisconnectEvent, 1);
            Dispose();
        }

        public void Dispose()
        {
            DisposeCore(fromPumpLoop: false);
        }

        private async Task SendFrameAsync(RailWorkerCommand command, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _lifecycleState) == StateDisposed, this);

            await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _lifecycleState) == StateDisposed, this);
                if (!_pipe.IsConnected)
                {
                    throw new IOException("RAIL worker control pipe is not connected.");
                }

                await IpcFraming.SendAsync(
                    _pipe,
                    command,
                    RailWorkerJsonContext.Default.RailWorkerCommand,
                    cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                try
                {
                    _writeLock.Release();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }

        private async Task PumpEventsLoopAsync()
        {
            CancellationToken readToken = _readCts.Token;
            try
            {
                while (!readToken.IsCancellationRequested && _pipe.IsConnected)
                {
                    RailWorkerEvent? evt = await IpcFraming.ReceiveAsync(
                        _pipe,
                        RailWorkerJsonContext.Default.RailWorkerEvent,
                        readToken).ConfigureAwait(false);

                    if (evt is null)
                    {
                        break;
                    }

                    DispatchEvent(evt);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or JsonException or InvalidDataException)
            {
                if (Volatile.Read(ref _suppressDisconnectEvent) == 0)
                {
                    AppDiagnostics.Warning("RailController", $"RAIL worker pipe read error sandbox='{_sandboxId}' pid={_processId}.", ex);
                }
            }
            finally
            {
                FailPendingCommands(new IOException("RAIL worker control pipe closed."));
                Volatile.Write(ref _trackedWindowCount, 0);

                if (Volatile.Read(ref _suppressDisconnectEvent) == 0)
                {
                    AppDiagnostics.Warning("RailController", $"RAIL worker pipe closed unexpectedly sandbox='{_sandboxId}' pid={_processId}; emitting disconnect 2308.");
                    // Worker pipe closed without an explicit SessionDisconnected frame (transport drop or worker exit).
                    NotifyDisconnectedOnce(disconnectReason: 2308, extendedDisconnectReason: 0);
                }

                DisposeCore(fromPumpLoop: true);
            }
        }

        private void DispatchEvent(RailWorkerEvent evt)
        {
            if (string.Equals(evt.Kind, RailWorkerEventKinds.CommandResult, StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(evt.CommandId)
                    && _pendingCommands.TryRemove(evt.CommandId, out TaskCompletionSource<RailWorkerEvent>? tcs))
                {
                    tcs.TrySetResult(evt);
                }
            }
            else if (string.Equals(evt.Kind, RailWorkerEventKinds.WindowCountChanged, StringComparison.OrdinalIgnoreCase))
            {
                Volatile.Write(ref _trackedWindowCount, evt.WindowCount);
                _onWindowCountChanged(evt.SandboxId, evt.WindowCount);
            }
            else if (string.Equals(evt.Kind, RailWorkerEventKinds.SessionError, StringComparison.OrdinalIgnoreCase))
            {
                _onSessionError(evt.SandboxId, evt.ErrorMessage ?? SandvisorLocalizer.Get("RailErr.SessionNotActive"));
            }
            else if (string.Equals(evt.Kind, RailWorkerEventKinds.SessionDisconnected, StringComparison.OrdinalIgnoreCase))
            {
                Volatile.Write(ref _trackedWindowCount, 0);
                NotifyDisconnectedOnce(evt.DisconnectReason ?? 0, evt.ExtendedDisconnectReason ?? 0);
            }
        }

        private void NotifyDisconnectedOnce(int disconnectReason, int extendedDisconnectReason)
        {
            if (Interlocked.Exchange(ref _disconnectNotified, 1) == 0)
            {
                _onDisconnected(this, disconnectReason, extendedDisconnectReason);
            }
        }

        private void FailPendingCommands(Exception exception)
        {
            foreach (string commandId in _pendingCommands.Keys.ToArray())
            {
                if (_pendingCommands.TryRemove(commandId, out TaskCompletionSource<RailWorkerEvent>? tcs))
                {
                    tcs.TrySetException(exception);
                }
            }
        }

        private void DisposeCore(bool fromPumpLoop)
        {
            // Atomically claim disposal ownership. When external teardown (DisconnectAndDisposeAsync /
            // TerminateAndDisposeAsync) has already moved state to StateExternalTeardown, the pump loop
            // defers disposal to that caller so _process is never disposed mid-WaitForExitAsync / TryKillProcess.
            if (fromPumpLoop)
            {
                if (Interlocked.CompareExchange(ref _lifecycleState, StateDisposed, StateActive) != StateActive)
                {
                    return;
                }
            }
            else if (Interlocked.Exchange(ref _lifecycleState, StateDisposed) == StateDisposed)
            {
                return;
            }

            try
            {
                _readCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            FailPendingCommands(new ObjectDisposedException(nameof(WorkerSession)));
            _pipe.Dispose();
            _process.Dispose();

            if (!fromPumpLoop)
            {
                try
                {
                    _pumpTask.Wait(TimeSpan.FromMilliseconds(200));
                }
                catch (AggregateException)
                {
                }
            }

            if (_writeLock.Wait(200))
            {
                _writeLock.Dispose();
            }

            _readCts.Dispose();
        }
    }
}
