using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Diagnostics;

namespace Sandvisor.Service.Orchestration;

internal readonly record struct StandalonePrimeResult(
    bool Primed,
    string? PrimedByUserSid = null,
    bool ExposedToUser = false);

/// <summary>
/// Primes a genuine interactive WTS Session 1 inside a headless template maintenance VM,
/// template provisioning VM, or Warm Standby VM by launching the pure-Win32, zero-Avalonia
/// <c>Sandvisor.App.exe --prime-session</c> helper inside an interactive host desktop session
/// over a single-use, PID-and-SID-verified Named Pipe and a <c>K_vm</c>-authenticated loopback
/// RDP tunnel.
/// </summary>
internal sealed partial class GuestSessionPrimer
{
    private const string AppExecutableName = "Sandvisor.App.exe";
    private const string PrimePipePrefix = "Sandvisor.PrimeSession.v1.";
    private const string InteractiveDesktopName = @"winsta0\default";

    private const int DefaultPrimeHelperTimeoutMs = 60_000;
    private const int DefaultPostLoginSettleMs = 2_000;
    private const int DefaultRailReadyDisconnectDelayMs = 350;
    // Must strictly exceed P1's WorkerPipeConnectTimeoutMs (10s) + WorkerResultHeadroomMs (10s)
    // + WorkerGracefulExitWaitMs/Reap (2.5s) so P1 always completes structured teardown first.
    private const int ResultTimeoutHeadroomMs = 25_000;
    private static readonly TimeSpan s_pipeConnectTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_bootstrapTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_helperGracefulExitTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan s_activeAttachWaitTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_postPrimeConfirmTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_pollInterval = TimeSpan.FromMilliseconds(250);

    private static readonly HashSet<string> s_allowedPrimeExecutables = new(
        [AppExecutableName],
        StringComparer.OrdinalIgnoreCase);

    private const uint TokenAdjustPrivileges = 0x0020u;
    private const uint TokenQuery = 0x0008u;
    private const uint SePrivilegeEnabled = 0x00000002u;
    private const uint MaximumAllowed = 0x02000000u;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;
    private const int TokenUserClass = 1;
    private const int TokenSessionIdClass = 12;
    private const int TokenElevationTypeClass = 18;
    private const int TokenLinkedTokenClass = 19;
    private const int TokenElevationClass = 20;
    private const uint TokenElevationTypeFull = 2u;
    private const uint TokenElevationTypeLimited = 3u;
    private const int WtsActiveState = 0;
    private const int WtsDisconnectedState = 4;
    private const uint InvalidSessionId = 0xFFFFFFFFu;
    private const uint CreateSuspended = 0x00000004u;
    private const uint CreateUnicodeEnvironment = 0x00000400u;
    private const uint CreateNoWindow = 0x08000000u;
    private const uint StartfUseShowWindow = 0x00000001u;
    private const ushort SwHide = 0;
    private const uint SynchronizeAccess = 0x00100000u;
    private const uint ProcessQueryLimitedInformation = 0x1000u;
    private const int ProcessBasicInformationClass = 0;
    private const uint StillActiveExitCode = 259u;
    private const int ErrorInsufficientBuffer = 122;

    private readonly SandboxRuntimeCoordinator _runtime;
    private readonly GuestControlClient _guestControl;
    private readonly ILogger _logger;

    public GuestSessionPrimer(
        SandboxRuntimeCoordinator runtime,
        GuestControlClient guestControl,
        ILogger logger)
    {
        _runtime = runtime;
        _guestControl = guestControl;
        _logger = logger;
    }

    public async Task PrimeIfNeededAsync(
        ActiveSandboxSession session,
        CallerIdentityInfo caller,
        string protectedPasswordBase64,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(caller);

        if (!session.TryAcquireExecScope(cancellationToken, out SessionExecScope? execScope) || execScope is null)
        {
            throw new InvalidOperationException(
                SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name));
        }

        using (execScope)
        {
            CancellationToken scopeToken = execScope.Token;
            try
            {
                await session.RdpPrimeGate.WaitAsync(scopeToken).ConfigureAwait(false);
                try
                {
                    // Fast path: Guest already has a logged-on interactive WTS session (Active or Disconnected).
                    GuestAgentIdentity initialIdentity = await _guestControl
                        .PingIdentityAsync(session.RuntimeVmId, scopeToken)
                        .ConfigureAwait(false);
                    if (initialIdentity.Ready && initialIdentity.HasInteractiveUserSession == true)
                    {
                        return;
                    }

                    // If another RDP client (e.g., Edit Desktop) is already attached or mid-logon,
                    // never spawn a competing primer that could kick the user's window.
                    if (session.RdpTunnel.ActiveConnectionCount > 0)
                    {
                        if (await WaitForExternalRdpLogonAsync(session, excludedPid: 0, scopeToken).ConfigureAwait(false))
                        {
                            return;
                        }
                    }

                    string appPath = ResolveVerifiedAppExecutablePath(
                        _runtime.ServiceImagePath,
                        _runtime.ServiceSignerThumbprint,
                        _runtime.SelfSignatureVerificationFailed)
                        ?? throw CreatePrimeFailureException(
                            session,
                            "Trusted Sandvisor.App.exe binary could not be resolved for session priming.");

                    (GuestSessionPrimeResult result, int helperPid) = await RunPrimeHelperAsync(
                        session,
                        caller,
                        appPath,
                        protectedPasswordBase64,
                        scopeToken).ConfigureAwait(false);

                    if (!result.Success)
                    {
                        // Self-heal if Edit Desktop connected concurrently and took over the single RDP session.
                        if (session.RdpTunnel.HasActiveConnectionOtherThanProcess(helperPid)
                            && await WaitForExternalRdpLogonAsync(session, excludedPid: helperPid, scopeToken).ConfigureAwait(false))
                        {
                            return;
                        }

                        throw CreatePrimeFailureException(
                            session,
                            string.Create(
                                CultureInfo.InvariantCulture,
                                $"Hidden RDP prime failed (reason={result.DisconnectReason?.ToString(CultureInfo.InvariantCulture) ?? "none"}, ext={result.ExtendedDisconnectReason?.ToString(CultureInfo.InvariantCulture) ?? "none"}): {result.ErrorMessage ?? "unknown error"}"));
                    }

                    // Confirm UserMgrSvc/WTS registered the interactive session before proceeding to WinGet.
                    if (await ConfirmInteractiveSessionAsync(
                            _guestControl,
                            session.RuntimeVmId,
                            requireDisconnected: false,
                            scopeToken).ConfigureAwait(false))
                    {
                        return;
                    }

                    throw CreatePrimeFailureException(
                        session,
                        "Hidden RDP logon completed, but GuestAgent did not confirm an interactive WTS session within 5 seconds.");
                }
                finally
                {
                    session.RdpPrimeGate.Release();
                }
            }
            catch (OperationCanceledException) when (scopeToken.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                throw new InvalidOperationException(
                    SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name));
            }
        }
    }

    /// <summary>
    /// Primes an interactive WTS Session 1 inside a standalone VM (template provisioning or Warm
    /// Standby) that does not have a long-lived <see cref="ActiveSandboxSession"/>. Creates and
    /// disposes a dedicated temporary <c>K_vm</c>-authenticated loopback RDP tunnel bound strictly
    /// to the resolved target user SID and spawned helper PID. Never throws on non-fatal failures.
    /// </summary>
    internal async Task<StandalonePrimeResult> TryPrimeStandaloneVmAsync(
        string sandboxId,
        Guid runtimeVmId,
        GuestControlClient guestControl,
        byte[]? sessionKey,
        string guestUsername,
        string protectedPasswordBase64,
        CallerIdentityInfo? targetCaller,
        IReadOnlyCollection<string>? allowedUserSids,
        bool useRailMode,
        int postLoginSettleMs,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(guestControl);

        if (runtimeVmId == Guid.Empty || sessionKey is null)
        {
            return default;
        }

        string? appPath = ResolveVerifiedAppExecutablePath(
            _runtime.ServiceImagePath,
            _runtime.ServiceSignerThumbprint,
            _runtime.SelfSignatureVerificationFailed);
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return default;
        }

        if (!TryAcquireStandaloneLaunchTarget(
                targetCaller,
                allowedUserSids,
                out SecurityIdentifier? targetUserSid,
                out SafeKernelHandle? userPrimaryToken))
        {
            return default;
        }

        using (userPrimaryToken)
        {
            if (targetUserSid is null)
            {
                return default;
            }

            await using var tunnel = LoopbackHvSocketTunnel.CreateForHvSocket(
                runtimeVmId,
                SandvisorConstants.RdpTunnelServiceId,
                allowedProcessIds: null,
                authorizedUserSid: targetUserSid.Value,
                allowSameUserSid: false,
                peerProcessValidator: null,
                sessionKeyProvider: () => sessionKey,
                authChannel: HvSocketAuthChannel.Rdp,
                diagnosticSink: new LoggerDiagnosticSinkAdapter(_logger));

            _ = tunnel.Start();

            (GuestSessionPrimeResult result, _, bool exposedToUser) = await ExecutePrimeHelperOnTunnelAsync(
                sandboxId: sandboxId,
                rdpTunnel: tunnel,
                guestUsername: guestUsername,
                protectedPasswordBase64: protectedPasswordBase64,
                appPath: appPath,
                targetUserSid: targetUserSid,
                userPrimaryToken: userPrimaryToken,
                useRailMode: useRailMode,
                postLoginSettleMs: postLoginSettleMs,
                timeoutMs: timeoutMs,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (!result.Success)
            {
                if (_logger.IsEnabled(LogLevel.Warning))
                {
                    _logger.LogWarning(
                        "Standalone guest session prime failed for '{SandboxId}' (useRail={UseRail}, reason={Reason}, ext={Ext}): {Error}",
                        sandboxId,
                        useRailMode,
                        result.DisconnectReason,
                        result.ExtendedDisconnectReason,
                        result.ErrorMessage ?? "unknown error");
                }

                return new StandalonePrimeResult(Primed: false, PrimedByUserSid: null, ExposedToUser: exposedToUser);
            }

            // Confirm via the caller-supplied GuestControlClient (which holds the VM's K_vm) that
            // Session 1 is logged on AND has completed transition to WTSDisconnected.
            if (await ConfirmInteractiveSessionAsync(
                    guestControl,
                    runtimeVmId,
                    requireDisconnected: true,
                    cancellationToken).ConfigureAwait(false))
            {
                return new StandalonePrimeResult(
                    Primed: true,
                    PrimedByUserSid: targetUserSid.Value,
                    ExposedToUser: exposedToUser);
            }

            if (_logger.IsEnabled(LogLevel.Warning))
            {
                _logger.LogWarning(
                    "Standalone guest session prime logon completed for '{SandboxId}', but GuestAgent did not confirm a disconnected interactive session within 5 seconds.",
                    sandboxId);
            }

            return new StandalonePrimeResult(Primed: false, PrimedByUserSid: null, ExposedToUser: exposedToUser);
        }
    }

    /// <summary>
    /// Inspects the currently active interactive host desktop session and returns its user SID
    /// only if it belongs to <paramref name="allowedUserSids"/> (an authenticated Sandvisor user).
    /// </summary>
    internal string? TryResolveActiveAllowedUserSid(IReadOnlyCollection<string>? allowedUserSids)
    {
        if (allowedUserSids is null || allowedUserSids.Count == 0)
        {
            return null;
        }

        if (IsCurrentProcessLocalSystem())
        {
            EnableLocalSystemCrossSessionPrivilegesBestEffort();

            if (TryFindActiveAllowedSession(allowedUserSids, acquirePrimaryToken: false, out string? resolvedSid, out _))
            {
                return resolvedSid;
            }

            return null;
        }

        if (!ProcessIdToSessionId((uint)Environment.ProcessId, out uint currentSessionId) || currentSessionId == 0)
        {
            return null;
        }

        string currentSid = ProcessTokenHelper.GetCurrentUserSid();
        return !ProcessTokenHelper.IsSystemAccountSid(currentSid) && ContainsSidOrdinalIgnoreCase(allowedUserSids, currentSid)
            ? currentSid
            : null;
    }

    internal static async Task<bool> ConfirmInteractiveSessionAsync(
        GuestControlClient guestControl,
        Guid runtimeVmId,
        bool requireDisconnected,
        CancellationToken cancellationToken)
    {
        long confirmStart = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(confirmStart) < s_postPrimeConfirmTimeout)
        {
            GuestAgentIdentity confirmIdentity = await guestControl
                .PingIdentityAsync(runtimeVmId, cancellationToken)
                .ConfigureAwait(false);

            // Gate strictly on Ready == true so transient Ping timeouts (default struct with
            // Ready=false, HasInteractiveUserSession=null) never trigger a false-positive pass.
            // When requireDisconnected is true (standalone Warm Standby / Template priming),
            // wait until WTS has completed transition to WTSDisconnected (still tolerating null
            // from older pre-hot-update GuestAgents).
            if (confirmIdentity.Ready
                && (confirmIdentity.HasInteractiveUserSession == true
                    || confirmIdentity.HasInteractiveUserSession is null)
                && (!requireDisconnected
                    || confirmIdentity.InteractiveSessionDisconnected == true
                    || confirmIdentity.InteractiveSessionDisconnected is null))
            {
                return true;
            }

            await Task.Delay(s_pollInterval, cancellationToken).ConfigureAwait(false);
        }

        return false;
    }

    internal static string? ResolveVerifiedAppExecutablePath(
        string? serviceImagePath,
        string? serviceSignerThumbprint,
        bool selfSignatureVerificationFailed)
    {
        if (string.IsNullOrWhiteSpace(serviceImagePath) || selfSignatureVerificationFailed)
        {
            return null;
        }

        string fullServicePath;
        try
        {
            fullServicePath = Path.GetFullPath(serviceImagePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        string? serviceDir = Path.GetDirectoryName(fullServicePath);
        if (string.IsNullOrEmpty(serviceDir))
        {
            return null;
        }

        string siblingAppPath = Path.Combine(serviceDir, AppExecutableName);
        if (!string.IsNullOrEmpty(serviceSignerThumbprint))
        {
            if (!File.Exists(siblingAppPath))
            {
                return null;
            }

            (bool allowed, _) = AuthenticodeVerifier.EvaluateClientAccess(
                siblingAppPath,
                fullServicePath,
                serviceSignerThumbprint,
                s_allowedPrimeExecutables,
                selfSignatureVerificationFailed: false);
            return allowed ? siblingAppPath : null;
        }

        // Unsigned local development build: prefer exact sibling, then exact matching
        // src\Sandvisor.App\bin\<relSubpath>\Sandvisor.App.exe (never cross-launch Debug from Release).
        if (File.Exists(siblingAppPath))
        {
            return siblingAppPath;
        }

        const string ServiceBinMarker = @"\src\Sandvisor.Service\bin\";
        int markerIndex = serviceDir.IndexOf(ServiceBinMarker, StringComparison.OrdinalIgnoreCase);
        if (markerIndex > 0)
        {
            string repoRoot = serviceDir[..markerIndex];
            string relativeSubpath = serviceDir[(markerIndex + ServiceBinMarker.Length)..];
            if (!string.IsNullOrWhiteSpace(relativeSubpath))
            {
                string devAppCandidate = Path.Combine(
                    repoRoot,
                    "src",
                    "Sandvisor.App",
                    "bin",
                    relativeSubpath,
                    AppExecutableName);
                if (File.Exists(devAppCandidate))
                {
                    return Path.GetFullPath(devAppCandidate);
                }
            }
        }

        return null;
    }

    private async Task<bool> WaitForExternalRdpLogonAsync(
        ActiveSandboxSession session,
        int excludedPid,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(startedAt) < s_activeAttachWaitTimeout)
        {
            GuestAgentIdentity identity = await _guestControl
                .PingIdentityAsync(session.RuntimeVmId, cancellationToken)
                .ConfigureAwait(false);
            if (identity.Ready && identity.HasInteractiveUserSession == true)
            {
                return true;
            }

            bool hasOtherRdp = excludedPid > 0
                ? session.RdpTunnel.HasActiveConnectionOtherThanProcess(excludedPid)
                : session.RdpTunnel.ActiveConnectionCount > 0;
            if (!hasOtherRdp)
            {
                return false;
            }

            await Task.Delay(s_pollInterval, cancellationToken).ConfigureAwait(false);
        }

        GuestAgentIdentity finalCheck = await _guestControl
            .PingIdentityAsync(session.RuntimeVmId, cancellationToken)
            .ConfigureAwait(false);
        return finalCheck.Ready && finalCheck.HasInteractiveUserSession == true;
    }

    private async Task<(GuestSessionPrimeResult Result, int HelperPid)> RunPrimeHelperAsync(
        ActiveSandboxSession session,
        CallerIdentityInfo caller,
        string appPath,
        string protectedPasswordBase64,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(caller.Sid))
        {
            throw CreatePrimeFailureException(session, "Caller SID is missing; cannot launch interactive session primer.");
        }

        SecurityIdentifier targetUserSid;
        try
        {
            targetUserSid = new SecurityIdentifier(caller.Sid.Trim());
        }
        catch (ArgumentException ex)
        {
            throw CreatePrimeFailureException(session, $"Invalid caller SID '{caller.Sid}': {ex.Message}");
        }

        using SafeKernelHandle? userPrimaryToken = AcquireHelperPrimaryTokenForCaller(
            caller,
            targetUserSid.Value,
            session);

        (GuestSessionPrimeResult result, int helperPid, _) = await ExecutePrimeHelperOnTunnelAsync(
            sandboxId: session.SandboxId,
            rdpTunnel: session.RdpTunnel,
            guestUsername: session.GuestUsername,
            protectedPasswordBase64: protectedPasswordBase64,
            appPath: appPath,
            targetUserSid: targetUserSid,
            userPrimaryToken: userPrimaryToken,
            useRailMode: false,
            postLoginSettleMs: DefaultPostLoginSettleMs,
            timeoutMs: DefaultPrimeHelperTimeoutMs,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return (result, helperPid);
    }

    private async Task<(GuestSessionPrimeResult Result, int HelperPid, bool ExposedToUser)> ExecutePrimeHelperOnTunnelAsync(
        string sandboxId,
        LoopbackHvSocketTunnel rdpTunnel,
        string guestUsername,
        string protectedPasswordBase64,
        string appPath,
        SecurityIdentifier targetUserSid,
        SafeKernelHandle? userPrimaryToken,
        bool useRailMode,
        int postLoginSettleMs,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        Span<byte> pipeEntropy = stackalloc byte[16];
        RandomNumberGenerator.Fill(pipeEntropy);
        string pipeName = $"{PrimePipePrefix}{Convert.ToHexStringLower(pipeEntropy)}";

        using NamedPipeServerStream pipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            pipeName,
            allowedUserSid: targetUserSid,
            maxNumberOfServerInstances: 1,
            firstPipeInstance: true);

        int helperPid = 0;
        int workerPid = 0;
        bool tunnelAllowed = false;
        bool exposedToUser = false;
        bool waitGracefulHelperExit = false;
        using var jobTracker = new ProcessTreeJobTracker(killOnClose: true);
        SafeKernelHandle? processHandle = null;
        SafeKernelHandle? threadHandle = null;

        try
        {
            string workingDirectory = Path.GetDirectoryName(appPath) ?? AppContext.BaseDirectory;
            string commandLine = string.Create(
                CultureInfo.InvariantCulture,
                $"\"{appPath}\" --prime-session --pipe {pipeName} --parent-pid {Environment.ProcessId}");

            (processHandle, threadHandle, helperPid) = userPrimaryToken is not null
                ? SpawnSuspendedProcessAsUser(userPrimaryToken, appPath, commandLine, workingDirectory)
                : SpawnSuspendedProcessDirect(appPath, commandLine, workingDirectory);

            jobTracker.AssignProcessHandle(processHandle);

            long childCreationTicks = TryReadProcessCreationTimeTicks(processHandle);
            if (ResumeThread(threadHandle) == uint.MaxValue)
            {
                int resumeErr = Marshal.GetLastPInvokeError();
                throw new Win32Exception(resumeErr, $"ResumeThread failed for prime helper PID {helperPid} (Win32 error {resumeErr}).");
            }

            threadHandle.Dispose();
            threadHandle = null;

            await WaitForVerifiedHelperPipeClientAsync(
                pipe,
                targetUserSid,
                helperPid,
                childCreationTicks,
                processHandle,
                cancellationToken).ConfigureAwait(false);

            GuestSessionPrimeBootstrap? bootstrap;
            using (var bootstrapCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                bootstrapCts.CancelAfter(s_bootstrapTimeout);
                bootstrap = await IpcFraming.ReceiveAsync(
                    pipe,
                    SandvisorIpcJsonContext.Default.GuestSessionPrimeBootstrap,
                    bootstrapCts.Token).ConfigureAwait(false);
            }

            if (bootstrap is null)
            {
                return (new GuestSessionPrimeResult(
                    Success: false,
                    ErrorMessage: "Prime helper closed the control pipe before reporting its hidden-desktop worker."), 0, false);
            }

            if (!string.IsNullOrWhiteSpace(bootstrap.ErrorMessage))
            {
                waitGracefulHelperExit = true;
                return (new GuestSessionPrimeResult(
                    Success: false,
                    ErrorMessage: bootstrap.ErrorMessage), 0, false);
            }

            if (!TryVerifyPrimeWorkerProcess(
                    workerPid: bootstrap.WorkerProcessId,
                    expectedWorkerCreationTicks: bootstrap.WorkerCreationTimeUtcTicks,
                    expectedParentPid: helperPid,
                    parentProcessHandle: processHandle,
                    expectedUserSid: targetUserSid.Value,
                    expectedAppPath: appPath,
                    requiredJobHandle: jobTracker.JobHandle,
                    out SafeKernelHandle? verifiedWorkerHandle,
                    out string? verifyFailure))
            {
                return (new GuestSessionPrimeResult(
                    Success: false,
                    ErrorMessage: verifyFailure ?? "Failed to verify hidden-desktop prime worker process."), 0, false);
            }

            // Keep verifiedWorkerHandle open across AllowProcessId so the kernel pins the exact
            // EPROCESS to workerPid and prevents PID reuse between verification and allowlisting.
            using (verifiedWorkerHandle)
            {
                workerPid = bootstrap.WorkerProcessId;
                tunnelAllowed = rdpTunnel.AllowProcessId(workerPid, allowedUserSid: targetUserSid.Value);
            }

            if (!tunnelAllowed)
            {
                return (new GuestSessionPrimeResult(
                    Success: false,
                    ErrorMessage: string.Create(
                        CultureInfo.InvariantCulture,
                        $"Unable to register hidden-desktop prime worker PID {workerPid} with loopback RDP tunnel.")), workerPid, false);
            }

            // Once the verified hidden-desktop worker PID is authorized on the RDP tunnel and the
            // request is dispatched (causing the coordinator to resume the worker), the VM is
            // considered exposed to targetUserSid even if a later timeout or I/O error occurs.
            exposedToUser = true;

            int clampedTimeoutMs = Math.Clamp(timeoutMs, 10_000, 120_000);
            int clampedSettleMs = Math.Clamp(postLoginSettleMs, 250, 10_000);
            var primeRequest = new GuestSessionPrimeRequest(
                SandboxId: sandboxId,
                LocalRdpTunnelPort: rdpTunnel.LocalPort,
                GuestUsername: guestUsername,
                ProtectedPasswordBase64: protectedPasswordBase64,
                TimeoutMs: clampedTimeoutMs,
                UseRailMode: useRailMode,
                PostLoginSettleMs: clampedSettleMs,
                RailReadyDisconnectDelayMs: useRailMode ? DefaultRailReadyDisconnectDelayMs : null);

            using var resultCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            resultCts.CancelAfter(TimeSpan.FromMilliseconds(clampedTimeoutMs + clampedSettleMs + ResultTimeoutHeadroomMs));

            await IpcFraming.SendAsync(
                pipe,
                primeRequest,
                SandvisorIpcJsonContext.Default.GuestSessionPrimeRequest,
                resultCts.Token).ConfigureAwait(false);

            GuestSessionPrimeResult? result = await IpcFraming.ReceiveAsync(
                pipe,
                SandvisorIpcJsonContext.Default.GuestSessionPrimeResult,
                resultCts.Token).ConfigureAwait(false);

            if (result is null)
            {
                return (new GuestSessionPrimeResult(
                    Success: false,
                    ErrorMessage: "Prime helper closed the control pipe without returning a result."), workerPid, exposedToUser);
            }

            waitGracefulHelperExit = true;
            return (result, workerPid, exposedToUser);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (new GuestSessionPrimeResult(
                Success: false,
                ErrorMessage: "Timed out waiting for hidden RDP session prime helper."), workerPid, exposedToUser);
        }
        catch (Exception ex) when (ex is IOException or Win32Exception or UnauthorizedAccessException)
        {
            return (new GuestSessionPrimeResult(
                Success: false,
                ErrorMessage: ex.Message), workerPid, exposedToUser);
        }
        finally
        {
            if (tunnelAllowed && workerPid > 0)
            {
                _ = rdpTunnel.RevokeProcessId(workerPid);
            }

            if (waitGracefulHelperExit
                && processHandle is not null
                && !processHandle.IsInvalid
                && !processHandle.IsClosed)
            {
                try
                {
                    using var exitWaitCts = new CancellationTokenSource(s_helperGracefulExitTimeout);
                    await WaitForKernelHandleExitAsync(processHandle, exitWaitCts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is OperationCanceledException or Win32Exception or ObjectDisposedException)
                {
                }
            }

            if (threadHandle is not null)
            {
                // Process failed before ResumeThread; terminate the suspended process cleanly.
                if (processHandle is not null && !processHandle.IsInvalid && !processHandle.IsClosed)
                {
                    _ = TerminateProcess(processHandle, 1u);
                }

                threadHandle.Dispose();
            }

            processHandle?.Dispose();
        }
    }

    private SafeKernelHandle? AcquireHelperPrimaryTokenForCaller(
        CallerIdentityInfo caller,
        string expectedUserSid,
        ActiveSandboxSession session)
    {
        if (IsCurrentProcessLocalSystem())
        {
            EnableLocalSystemCrossSessionPrivilegesBestEffort();

            SafeKernelHandle? userPrimaryToken = AcquireCallerInteractivePrimaryToken(caller, expectedUserSid);
            if (userPrimaryToken is null || userPrimaryToken.IsInvalid)
            {
                userPrimaryToken?.Dispose();
                throw CreatePrimeFailureException(
                    session,
                    $"No active or disconnected interactive host session was found for user SID '{expectedUserSid}'.");
            }

            return userPrimaryToken;
        }

        // Local unsigned --console developer mode (non-LocalSystem): launch directly in the current
        // interactive session only if running in Session > 0 under the exact same user SID.
        if (!ProcessIdToSessionId((uint)Environment.ProcessId, out uint currentSessionId) || currentSessionId == 0)
        {
            throw CreatePrimeFailureException(
                session,
                "Non-LocalSystem service process is not running in an interactive host session.");
        }

        string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();
        if (!string.Equals(currentUserSid, expectedUserSid, StringComparison.OrdinalIgnoreCase))
        {
            throw CreatePrimeFailureException(
                session,
                $"Non-LocalSystem console service user SID '{currentUserSid}' does not match caller SID '{expectedUserSid}'.");
        }

        return null;
    }

    private static bool TryAcquireStandaloneLaunchTarget(
        CallerIdentityInfo? targetCaller,
        IReadOnlyCollection<string>? allowedUserSids,
        out SecurityIdentifier? targetUserSid,
        out SafeKernelHandle? userPrimaryToken)
    {
        targetUserSid = null;
        userPrimaryToken = null;

        bool isLocalSystem = IsCurrentProcessLocalSystem();
        if (isLocalSystem)
        {
            EnableLocalSystemCrossSessionPrivilegesBestEffort();

            if (targetCaller is not null)
            {
                if (string.IsNullOrWhiteSpace(targetCaller.Sid) || ProcessTokenHelper.IsSystemAccountSid(targetCaller.Sid))
                {
                    return false;
                }

                try
                {
                    targetUserSid = new SecurityIdentifier(targetCaller.Sid.Trim());
                }
                catch (ArgumentException)
                {
                    return false;
                }

                SafeKernelHandle? token = AcquireCallerInteractivePrimaryToken(targetCaller, targetUserSid.Value);
                if (token is null || token.IsInvalid)
                {
                    token?.Dispose();
                    targetUserSid = null;
                    return false;
                }

                userPrimaryToken = token;
                return true;
            }

            if (allowedUserSids is null || allowedUserSids.Count == 0)
            {
                return false;
            }

            if (!TryFindActiveAllowedSession(
                    allowedUserSids,
                    acquirePrimaryToken: true,
                    out string? activeSid,
                    out SafeKernelHandle? activeToken)
                || string.IsNullOrWhiteSpace(activeSid)
                || activeToken is null
                || activeToken.IsInvalid)
            {
                activeToken?.Dispose();
                return false;
            }

            try
            {
                targetUserSid = new SecurityIdentifier(activeSid);
                userPrimaryToken = activeToken;
                return true;
            }
            catch (ArgumentException)
            {
                activeToken.Dispose();
                return false;
            }
        }

        // Non-LocalSystem (--console dev / elevated test harness): only prime directly when
        // running inside an interactive host session (> 0) for the matching user SID.
        if (!ProcessIdToSessionId((uint)Environment.ProcessId, out uint currentSessionId) || currentSessionId == 0)
        {
            return false;
        }

        string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();
        if (ProcessTokenHelper.IsSystemAccountSid(currentUserSid))
        {
            return false;
        }

        if (targetCaller is not null)
        {
            if (!string.Equals(currentUserSid, targetCaller.Sid, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        else if (allowedUserSids is null || !ContainsSidOrdinalIgnoreCase(allowedUserSids, currentUserSid))
        {
            return false;
        }

        try
        {
            targetUserSid = new SecurityIdentifier(currentUserSid);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool IsCurrentProcessLocalSystem()
    {
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        return current.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;
    }

    private static bool TryFindActiveAllowedSession(
        IReadOnlyCollection<string> allowedUserSids,
        bool acquirePrimaryToken,
        out string? matchedSid,
        out SafeKernelHandle? primaryToken)
    {
        matchedSid = null;
        primaryToken = null;

        List<uint> activeSessions = [];
        List<uint> disconnectedSessions = [];
        EnumerateInteractiveHostSessions(activeSessions, disconnectedSessions);
        if (activeSessions.Count == 0)
        {
            return false;
        }

        // Prefer the active physical console session first so multi-session hosts select the
        // foreground desktop user rather than an arbitrary secondary session.
        uint activeConsoleSession = WTSGetActiveConsoleSessionId();
        if (activeConsoleSession != 0 && activeConsoleSession != InvalidSessionId)
        {
            int consoleIdx = activeSessions.IndexOf(activeConsoleSession);
            if (consoleIdx > 0)
            {
                activeSessions.RemoveAt(consoleIdx);
                activeSessions.Insert(0, activeConsoleSession);
            }
        }

        for (int i = 0; i < activeSessions.Count; i++)
        {
            if (TryAcquireSessionToken(
                    activeSessions[i],
                    sid => !ProcessTokenHelper.IsSystemAccountSid(sid) && ContainsSidOrdinalIgnoreCase(allowedUserSids, sid),
                    acquirePrimaryToken,
                    requireElevatedToken: false,
                    out matchedSid,
                    out primaryToken))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryAcquireSessionToken(
        uint sessionId,
        Func<string, bool> isAllowedSid,
        bool acquirePrimaryToken,
        bool requireElevatedToken,
        out string? matchedSid,
        out SafeKernelHandle? primaryToken)
    {
        matchedSid = null;
        primaryToken = null;

        if (!WTSQueryUserToken(sessionId, out SafeKernelHandle wtsToken) || wtsToken.IsInvalid)
        {
            wtsToken.Dispose();
            return false;
        }

        using (wtsToken)
        {
            if (!TryExtractTokenUserSid(wtsToken, out string? actualSid)
                || string.IsNullOrWhiteSpace(actualSid)
                || !isAllowedSid(actualSid))
            {
                return false;
            }

            if (acquirePrimaryToken)
            {
                if (!TryCreatePrimaryTokenForSession(
                        wtsToken,
                        sessionId,
                        requireElevatedToken,
                        out SafeKernelHandle? duplicated)
                    || duplicated is null
                    || duplicated.IsInvalid)
                {
                    duplicated?.Dispose();
                    return false;
                }

                primaryToken = duplicated;
            }

            matchedSid = actualSid;
            return true;
        }
    }

    private static unsafe bool TryCreatePrimaryTokenForSession(
        SafeKernelHandle wtsToken,
        uint sessionId,
        bool requireElevatedToken,
        out SafeKernelHandle? primaryToken)
    {
        primaryToken = null;

        if (!requireElevatedToken)
        {
            if (!DuplicateTokenEx(
                    wtsToken,
                    MaximumAllowed,
                    nint.Zero,
                    SecurityImpersonation,
                    TokenPrimary,
                    out SafeKernelHandle duplicated)
                || duplicated.IsInvalid)
            {
                duplicated.Dispose();
                return false;
            }

            primaryToken = duplicated;
            return true;
        }

        // Preserve High-IL isolation when an elevated administrator triggered priming (e.g., template
        // provisioning or maintenance): resolve the linked full admin token rather than spawning the
        // helper at Medium IL where non-elevated processes in the same desktop session could tamper with it.
        uint elevationType = 0;
        if (!GetTokenInformation(
                wtsToken,
                TokenElevationTypeClass,
                &elevationType,
                sizeof(uint),
                out _))
        {
            return false;
        }

        SafeKernelHandle? elevatedPrimary = null;
        if (elevationType == TokenElevationTypeFull || IsTokenElevated(wtsToken))
        {
            if (!DuplicateTokenEx(
                    wtsToken,
                    MaximumAllowed,
                    nint.Zero,
                    SecurityImpersonation,
                    TokenPrimary,
                    out SafeKernelHandle duplicated)
                || duplicated.IsInvalid)
            {
                duplicated.Dispose();
                return false;
            }

            elevatedPrimary = duplicated;
        }
        else if (elevationType == TokenElevationTypeLimited)
        {
            TokenLinkedToken linked = default;
            if (!GetTokenInformation(
                    wtsToken,
                    TokenLinkedTokenClass,
                    &linked,
                    (uint)sizeof(TokenLinkedToken),
                    out _)
                || linked.LinkedToken == nint.Zero)
            {
                return false;
            }

            using var rawLinkedHandle = new SafeKernelHandle(linked.LinkedToken, ownsHandle: true);
            if (!DuplicateTokenEx(
                    rawLinkedHandle,
                    MaximumAllowed,
                    nint.Zero,
                    SecurityImpersonation,
                    TokenPrimary,
                    out SafeKernelHandle duplicated)
                || duplicated.IsInvalid)
            {
                duplicated.Dispose();
                return false;
            }

            elevatedPrimary = duplicated;
        }
        else
        {
            return false;
        }

        if (!IsTokenElevated(elevatedPrimary))
        {
            elevatedPrimary.Dispose();
            return false;
        }

        uint tokenSessionId = 0;
        if (!GetTokenInformation(
                elevatedPrimary,
                TokenSessionIdClass,
                &tokenSessionId,
                sizeof(uint),
                out _)
            || tokenSessionId != sessionId)
        {
            if (!SetTokenInformation(
                    elevatedPrimary,
                    TokenSessionIdClass,
                    &sessionId,
                    sizeof(uint)))
            {
                elevatedPrimary.Dispose();
                return false;
            }
        }

        primaryToken = elevatedPrimary;
        return true;
    }

    private static unsafe bool IsTokenElevated(SafeKernelHandle tokenHandle)
    {
        TokenElevation elevation = default;
        if (!GetTokenInformation(
                tokenHandle,
                TokenElevationClass,
                &elevation,
                (uint)sizeof(TokenElevation),
                out _))
        {
            return false;
        }

        return elevation.TokenIsElevated != 0;
    }

    private static bool ContainsSidOrdinalIgnoreCase(IReadOnlyCollection<string> sids, string candidate)
    {
        foreach (string sid in sids)
        {
            if (string.Equals(sid, candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static async Task WaitForVerifiedHelperPipeClientAsync(
        NamedPipeServerStream pipe,
        SecurityIdentifier expectedUserSid,
        int expectedPid,
        long expectedCreationTicks,
        SafeKernelHandle childProcessHandle,
        CancellationToken cancellationToken)
    {
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectCts.CancelAfter(s_pipeConnectTimeout);

        using var exitWatchCts = CancellationTokenSource.CreateLinkedTokenSource(connectCts.Token);
        Task exitTask = WaitForKernelHandleExitAsync(childProcessHandle, exitWatchCts.Token);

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

                    cancellationToken.ThrowIfCancellationRequested();

                    if (exitTask.IsCompletedSuccessfully)
                    {
                        throw new IOException($"Prime helper PID {expectedPid} exited before connecting to the control pipe.");
                    }

                    throw new OperationCanceledException(connectCts.Token);
                }

                await connectTask.ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();

                try
                {
                    CallerIdentityInfo client = PipeSecurityHelper.VerifyClientCaller(pipe, expectedUserSid);
                    bool pidMatches = client.ProcessId == expectedPid;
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

                // Unexpected caller connected; disconnect and keep waiting for our spawned child.
                pipe.Disconnect();
            }

            cancellationToken.ThrowIfCancellationRequested();
            throw new OperationCanceledException(connectCts.Token);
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
                out Microsoft.Win32.SafeHandles.SafeWaitHandle duplicatedWaitHandle,
                SynchronizeAccess,
                inheritHandle: false,
                options: 0u)
            || duplicatedWaitHandle.IsInvalid)
        {
            duplicatedWaitHandle.Dispose();
            int dupErr = Marshal.GetLastPInvokeError();
            throw new Win32Exception(dupErr, $"DuplicateHandle(Synchronize) failed for prime helper process (Win32 error {dupErr}).");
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

    private static SafeKernelHandle? AcquireCallerInteractivePrimaryToken(
        CallerIdentityInfo caller,
        string expectedUserSid)
    {
        bool requireElevatedToken = caller.IsElevatedAdmin;
        bool MatchesExpectedSid(string sid) =>
            string.Equals(sid, expectedUserSid, StringComparison.OrdinalIgnoreCase);

        // Try caller's own session first when > 0, then fall through to all interactive WTS sessions
        // matching caller.Sid (handles SSH/Task Scheduler caller.SessionId == 0 and host RDP session switches).
        if (caller.SessionId > 0
            && TryAcquireSessionToken(
                (uint)caller.SessionId,
                MatchesExpectedSid,
                acquirePrimaryToken: true,
                requireElevatedToken: requireElevatedToken,
                out _,
                out SafeKernelHandle? directToken))
        {
            return directToken;
        }

        List<uint> activeSessions = [];
        List<uint> disconnectedSessions = [];
        EnumerateInteractiveHostSessions(activeSessions, disconnectedSessions);

        for (int i = 0; i < activeSessions.Count; i++)
        {
            uint sid = activeSessions[i];
            if (sid == (uint)caller.SessionId)
            {
                continue;
            }

            if (TryAcquireSessionToken(
                    sid,
                    MatchesExpectedSid,
                    acquirePrimaryToken: true,
                    requireElevatedToken: requireElevatedToken,
                    out _,
                    out SafeKernelHandle? token))
            {
                return token;
            }
        }

        for (int i = 0; i < disconnectedSessions.Count; i++)
        {
            uint sid = disconnectedSessions[i];
            if (sid == (uint)caller.SessionId)
            {
                continue;
            }

            if (TryAcquireSessionToken(
                    sid,
                    MatchesExpectedSid,
                    acquirePrimaryToken: true,
                    requireElevatedToken: requireElevatedToken,
                    out _,
                    out SafeKernelHandle? token))
            {
                return token;
            }
        }

        return null;
    }

    private static unsafe void EnumerateInteractiveHostSessions(
        List<uint> activeSessions,
        List<uint> disconnectedSessions)
    {
        nint sessionsPtr = nint.Zero;
        uint count = 0;
        if (!WTSEnumerateSessionsW(nint.Zero, 0u, 1u, out sessionsPtr, out count)
            || sessionsPtr == nint.Zero
            || count == 0)
        {
            return;
        }

        try
        {
            WtsSessionInfoW* entries = (WtsSessionInfoW*)sessionsPtr;
            for (uint i = 0; i < count; i++)
            {
                WtsSessionInfoW entry = entries[i];
                if (entry.SessionId == 0)
                {
                    continue;
                }

                if (entry.State == WtsActiveState)
                {
                    activeSessions.Add(entry.SessionId);
                }
                else if (entry.State == WtsDisconnectedState)
                {
                    disconnectedSessions.Add(entry.SessionId);
                }
            }
        }
        finally
        {
            WTSFreeMemory(sessionsPtr);
        }
    }

    private static unsafe bool TryExtractTokenUserSid(SafeKernelHandle tokenHandle, out string? sidString)
    {
        sidString = null;
        _ = GetTokenInformation(tokenHandle, TokenUserClass, null, 0u, out uint needed);
        if (needed == 0 || needed > 4096)
        {
            return false;
        }

        byte[] buffer = new byte[needed];
        fixed (byte* bufPtr = buffer)
        {
            if (!GetTokenInformation(tokenHandle, TokenUserClass, bufPtr, needed, out _))
            {
                return false;
            }

            nint sidPtr = *(nint*)bufPtr;
            if (sidPtr == nint.Zero)
            {
                return false;
            }

            sidString = new SecurityIdentifier(sidPtr).Value;
            return true;
        }
    }

    private static unsafe (SafeKernelHandle ProcessHandle, SafeKernelHandle ThreadHandle, int ProcessId) SpawnSuspendedProcessAsUser(
        SafeKernelHandle primaryToken,
        string appPath,
        string commandLine,
        string workingDirectory)
    {
        if (!CreateEnvironmentBlock(out nint envBlock, primaryToken, inherit: false) || envBlock == nint.Zero)
        {
            int envErr = Marshal.GetLastPInvokeError();
            throw new Win32Exception(envErr, $"CreateEnvironmentBlock failed (Win32 error {envErr}).");
        }

        try
        {
            char[] cmdBuffer = new char[commandLine.Length + 1];
            commandLine.CopyTo(cmdBuffer);

            char[] desktopBuffer = new char[InteractiveDesktopName.Length + 1];
            InteractiveDesktopName.CopyTo(desktopBuffer);

            ProcessInformation procInfo;
            fixed (char* cmdPtr = cmdBuffer)
            fixed (char* desktopPtr = desktopBuffer)
            {
                var startupInfo = new StartupInfoW
                {
                    Cb = (uint)sizeof(StartupInfoW),
                    Desktop = (nint)desktopPtr,
                    Flags = StartfUseShowWindow,
                    ShowWindow = SwHide,
                };

                uint flags = CreateSuspended | CreateNoWindow | CreateUnicodeEnvironment;
                if (!CreateProcessAsUserW(
                        primaryToken,
                        appPath,
                        cmdPtr,
                        nint.Zero,
                        nint.Zero,
                        inheritHandles: false,
                        flags,
                        envBlock,
                        workingDirectory,
                        in startupInfo,
                        out procInfo))
                {
                    int createErr = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        createErr,
                        $"CreateProcessAsUserW failed for '{appPath}' (Win32 error {createErr}).");
                }
            }

            return (
                new SafeKernelHandle(procInfo.ProcessHandle, ownsHandle: true),
                new SafeKernelHandle(procInfo.ThreadHandle, ownsHandle: true),
                checked((int)procInfo.ProcessId));
        }
        finally
        {
            _ = DestroyEnvironmentBlock(envBlock);
        }
    }

    private static unsafe (SafeKernelHandle ProcessHandle, SafeKernelHandle ThreadHandle, int ProcessId) SpawnSuspendedProcessDirect(
        string appPath,
        string commandLine,
        string workingDirectory)
    {
        char[] cmdBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(cmdBuffer);

        ProcessInformation procInfo;
        fixed (char* cmdPtr = cmdBuffer)
        {
            var startupInfo = new StartupInfoW
            {
                Cb = (uint)sizeof(StartupInfoW),
                Flags = StartfUseShowWindow,
                ShowWindow = SwHide,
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
                    $"CreateProcessW failed for '{appPath}' (Win32 error {createErr}).");
            }
        }

        return (
            new SafeKernelHandle(procInfo.ProcessHandle, ownsHandle: true),
            new SafeKernelHandle(procInfo.ThreadHandle, ownsHandle: true),
            checked((int)procInfo.ProcessId));
    }

    private static void EnableLocalSystemCrossSessionPrivilegesBestEffort()
    {
        TryEnableCurrentProcessPrivilege("SeTcbPrivilege");
        TryEnableCurrentProcessPrivilege("SeAssignPrimaryTokenPrivilege");
        TryEnableCurrentProcessPrivilege("SeIncreaseQuotaPrivilege");
    }

    private static unsafe void TryEnableCurrentProcessPrivilege(string privilegeName)
    {
        if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out SafeKernelHandle tokenHandle)
            || tokenHandle.IsInvalid)
        {
            tokenHandle.Dispose();
            return;
        }

        using (tokenHandle)
        {
            if (!LookupPrivilegeValueW(null, privilegeName, out Luid luid))
            {
                return;
            }

            var privileges = new TokenPrivileges
            {
                PrivilegeCount = 1u,
                Privilege = new LuidAndAttributes
                {
                    Luid = luid,
                    Attributes = SePrivilegeEnabled,
                },
            };

            _ = AdjustTokenPrivileges(tokenHandle, disableAllPrivileges: false, in privileges, 0u, nint.Zero, nint.Zero);
        }
    }

    internal static unsafe bool TryVerifyPrimeWorkerProcess(
        int workerPid,
        long expectedWorkerCreationTicks,
        int expectedParentPid,
        SafeKernelHandle parentProcessHandle,
        string expectedUserSid,
        string expectedAppPath,
        SafeKernelHandle? requiredJobHandle,
        out SafeKernelHandle? verifiedWorkerHandle,
        out string? failureReason)
    {
        verifiedWorkerHandle = null;
        failureReason = null;
        if (workerPid <= 0
            || expectedParentPid <= 0
            || workerPid == expectedParentPid
            || expectedWorkerCreationTicks <= 0
            || parentProcessHandle is null
            || parentProcessHandle.IsInvalid
            || parentProcessHandle.IsClosed
            || string.IsNullOrWhiteSpace(expectedUserSid)
            || string.IsNullOrWhiteSpace(expectedAppPath))
        {
            failureReason = "Invalid hidden-desktop prime worker bootstrap parameters.";
            return false;
        }

        SafeKernelHandle? workerHandle = OpenProcess(
            ProcessQueryLimitedInformation,
            bInheritHandle: false,
            (uint)workerPid);
        try
        {
            if (workerHandle.IsInvalid)
            {
                int openErr = Marshal.GetLastPInvokeError();
                failureReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"OpenProcess failed for hidden-desktop prime worker PID {workerPid} (Win32 error {openErr}).");
                return false;
            }

            if (!GetExitCodeProcess(workerHandle, out uint exitCode) || exitCode != StillActiveExitCode)
            {
                failureReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"Hidden-desktop prime worker PID {workerPid} is not active.");
                return false;
            }

            if (requiredJobHandle is not null)
            {
                if (requiredJobHandle.IsInvalid
                    || requiredJobHandle.IsClosed
                    || !IsProcessInJob(workerHandle, requiredJobHandle, out bool inRequiredJob)
                    || !inRequiredJob)
                {
                    failureReason = string.Create(
                        CultureInfo.InvariantCulture,
                        $"Hidden-desktop prime worker PID {workerPid} is not a member of the coordinator job object.");
                    return false;
                }
            }

            long observedCreationTicks = TryReadProcessCreationTimeTicks(workerHandle);
            if (observedCreationTicks <= 0 || observedCreationTicks != expectedWorkerCreationTicks)
            {
                failureReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"Hidden-desktop prime worker PID {workerPid} creation timestamp mismatch.");
                return false;
            }

            ProcessBasicInformation basicInfo = default;
            int ntStatus = NtQueryInformationProcess(
                workerHandle,
                ProcessBasicInformationClass,
                &basicInfo,
                (uint)sizeof(ProcessBasicInformation),
                out _);
            if (ntStatus != 0
                || basicInfo.UniqueProcessId != (nuint)workerPid
                || basicInfo.InheritedFromUniqueProcessId != (nuint)expectedParentPid)
            {
                failureReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"Hidden-desktop prime worker PID {workerPid} is not a verified child of coordinator PID {expectedParentPid}.");
                return false;
            }

            if (!ProcessIdToSessionId((uint)workerPid, out uint workerSessionId)
                || !ProcessIdToSessionId((uint)expectedParentPid, out uint parentSessionId)
                || workerSessionId == 0
                || workerSessionId != parentSessionId)
            {
                failureReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"Hidden-desktop prime worker PID {workerPid} session mismatch.");
                return false;
            }

            if (!OpenProcessTokenHandle(workerHandle, TokenQuery, out SafeKernelHandle workerToken)
                || workerToken.IsInvalid)
            {
                workerToken.Dispose();
                failureReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"OpenProcessToken failed for hidden-desktop prime worker PID {workerPid}.");
                return false;
            }

            using (workerToken)
            {
                if (!TryExtractTokenUserSid(workerToken, out string? actualWorkerSid)
                    || !string.Equals(actualWorkerSid, expectedUserSid.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    failureReason = string.Create(
                        CultureInfo.InvariantCulture,
                        $"Hidden-desktop prime worker PID {workerPid} SID does not match authorized user SID.");
                    return false;
                }

                if (!OpenProcessTokenHandle(parentProcessHandle, TokenQuery, out SafeKernelHandle parentToken)
                    || parentToken.IsInvalid)
                {
                    parentToken.Dispose();
                    failureReason = string.Create(
                        CultureInfo.InvariantCulture,
                        $"OpenProcessToken failed for coordinator PID {expectedParentPid}.");
                    return false;
                }

                using (parentToken)
                {
                    if (IsTokenElevated(workerToken) != IsTokenElevated(parentToken))
                    {
                        failureReason = string.Create(
                            CultureInfo.InvariantCulture,
                            $"Hidden-desktop prime worker PID {workerPid} elevation level does not match coordinator PID {expectedParentPid}.");
                        return false;
                    }
                }
            }

            string? actualImagePath = TryQueryFullProcessImageName(workerHandle);
            if (string.IsNullOrWhiteSpace(actualImagePath))
            {
                failureReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"QueryFullProcessImageNameW failed for hidden-desktop prime worker PID {workerPid}.");
                return false;
            }

            string normalizedActual;
            string normalizedExpected;
            try
            {
                normalizedActual = Path.GetFullPath(actualImagePath);
                normalizedExpected = Path.GetFullPath(expectedAppPath);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                failureReason = $"Invalid image path while verifying hidden-desktop prime worker PID {workerPid}: {ex.Message}";
                return false;
            }

            if (!string.Equals(normalizedActual, normalizedExpected, StringComparison.OrdinalIgnoreCase))
            {
                failureReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"Hidden-desktop prime worker PID {workerPid} image path does not match verified Sandvisor.App.exe.");
                return false;
            }

            // Transfer open handle ownership to caller so the PID stays pinned until allowlisted.
            verifiedWorkerHandle = workerHandle;
            workerHandle = null;
            return true;
        }
        finally
        {
            workerHandle?.Dispose();
        }
    }

    private static unsafe string? TryQueryFullProcessImageName(SafeKernelHandle processHandle)
    {
        int capacity = 512;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            char[] buffer = new char[capacity];
            uint length = (uint)buffer.Length;
            fixed (char* bufPtr = buffer)
            {
                if (QueryFullProcessImageNameW(processHandle, 0u, bufPtr, ref length))
                {
                    return length > 0 ? new string(bufPtr, 0, checked((int)length)) : null;
                }
            }

            int err = Marshal.GetLastPInvokeError();
            if (err != ErrorInsufficientBuffer || capacity >= 32_768)
            {
                return null;
            }

            capacity *= 2;
        }

        return null;
    }

    internal static long TryReadProcessCreationTimeTicks(SafeKernelHandle processHandle)
    {
        if (GetProcessTimes(processHandle, out NativeFileTime creationTime, out _, out _, out _))
        {
            long rawFileTime = ((long)creationTime.DwHighDateTime << 32) | creationTime.DwLowDateTime;
            if (rawFileTime > 0)
            {
                try
                {
                    // Match ProcessTokenHelper.InspectProcessIdentity (.NET DateTime UTC ticks, 0001 epoch).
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

    private InvalidOperationException CreatePrimeFailureException(ActiveSandboxSession session, string diagnosticDetail)
    {
        if (_logger.IsEnabled(LogLevel.Warning))
        {
            _logger.LogWarning(
                "Interactive guest session priming failed for sandbox '{SandboxId}': {Detail}",
                session.SandboxId,
                diagnosticDetail);
        }

        return new InvalidOperationException(SandvisorLocalizer.Get("SoftwareErr.SessionPrimeFailed"));
    }

    private sealed class OwnedProcessWaitHandle : WaitHandle
    {
        public OwnedProcessWaitHandle(Microsoft.Win32.SafeHandles.SafeWaitHandle ownedDuplicatedHandle)
        {
            SafeWaitHandle = ownedDuplicatedHandle;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WtsSessionInfoW
    {
        public uint SessionId;
        public nint WinStationName;
        public int State;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LuidAndAttributes
    {
        public Luid Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public LuidAndAttributes Privilege;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenElevation
    {
        public uint TokenIsElevated;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenLinkedToken
    {
        public nint LinkedToken;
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

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public int ExitStatus;
        public nint PebBaseAddress;
        public nuint AffinityMask;
        public int BasePriority;
        public nuint UniqueProcessId;
        public nuint InheritedFromUniqueProcessId;
    }

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSEnumerateSessionsW(
        nint hServer,
        uint reserved,
        uint version,
        out nint ppSessionInfo,
        out uint pCount);

    [LibraryImport("wtsapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void WTSFreeMemory(nint pMemory);

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQueryUserToken(uint sessionId, out SafeKernelHandle phToken);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(
        nint processHandle,
        uint desiredAccess,
        out SafeKernelHandle tokenHandle);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessTokenHandle(
        SafeKernelHandle processHandle,
        uint desiredAccess,
        out SafeKernelHandle tokenHandle);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial SafeKernelHandle OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetExitCodeProcess(
        SafeKernelHandle hProcess,
        out uint lpExitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsProcessInJob(
        SafeKernelHandle processHandle,
        SafeKernelHandle jobHandle,
        [MarshalAs(UnmanagedType.Bool)] out bool result);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageNameW(
        SafeKernelHandle hProcess,
        uint dwFlags,
        char* lpExeName,
        ref uint lpdwSize);

    [LibraryImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int NtQueryInformationProcess(
        SafeKernelHandle processHandle,
        int processInformationClass,
        void* processInformation,
        uint processInformationLength,
        out uint returnLength);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool LookupPrivilegeValueW(
        string? lpSystemName,
        string lpName,
        out Luid lpLuid);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AdjustTokenPrivileges(
        SafeKernelHandle tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        in TokenPrivileges newState,
        uint bufferLength,
        nint previousState,
        nint returnLength);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateTokenEx(
        SafeKernelHandle hExistingToken,
        uint dwDesiredAccess,
        nint lpTokenAttributes,
        int impersonationLevel,
        int tokenType,
        out SafeKernelHandle phNewToken);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetTokenInformation(
        SafeKernelHandle tokenHandle,
        int tokenInformationClass,
        void* tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool SetTokenInformation(
        SafeKernelHandle tokenHandle,
        int tokenInformationClass,
        void* tokenInformation,
        uint tokenInformationLength);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool CreateProcessAsUserW(
        SafeKernelHandle hToken,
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

    [LibraryImport("userenv.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateEnvironmentBlock(
        out nint lpEnvironment,
        SafeKernelHandle hToken,
        [MarshalAs(UnmanagedType.Bool)] bool inherit);

    [LibraryImport("userenv.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyEnvironmentBlock(nint lpEnvironment);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint ResumeThread(SafeKernelHandle hThread);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TerminateProcess(SafeKernelHandle hProcess, uint uExitCode);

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
        out Microsoft.Win32.SafeHandles.SafeWaitHandle lpTargetHandle,
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint options);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint WTSGetActiveConsoleSessionId();

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetCurrentProcess();
}
