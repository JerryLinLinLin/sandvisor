using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Routes multi-sandbox GUI automation commands from authenticated Named Pipe callers
/// through each sandbox's K_vm-authenticated HvSocket control channel to GuestAgent,
/// enforcing ownership, clipboard isolation policy, teardown cancellation, and per-sandbox
/// serialization without blocking cross-sandbox concurrency or <c>gui wait</c> polling.
/// </summary>
internal sealed class SandboxGuiCoordinator
{
    private const int DefaultWaitTimeoutSeconds = 15;
    private const int MinWaitTimeoutSeconds = 1;
    private const int MaxWaitTimeoutSeconds = 300;
    private const int DefaultActionTimeoutSeconds = 25;
    private const int MaxActionTimeoutSeconds = 65;

    private static readonly TimeSpan s_waitPollInterval = TimeSpan.FromMilliseconds(300);
    private static readonly TimeSpan s_waitProbeRpcTimeout = TimeSpan.FromSeconds(5);

    private readonly SandvisorConfigStore _configStore;
    private readonly GuestControlClient _guestControlClient;
    private readonly SandboxRuntimeCoordinator _runtimeCoordinator;
    private readonly ILogger _logger;
    private readonly Func<CallerIdentityInfo, bool> _isEffectiveAdmin;

    public SandboxGuiCoordinator(
        SandvisorConfigStore configStore,
        GuestControlClient guestControlClient,
        SandboxRuntimeCoordinator runtimeCoordinator,
        ILogger logger,
        Func<CallerIdentityInfo, bool> isEffectiveAdmin)
    {
        _configStore = configStore;
        _guestControlClient = guestControlClient;
        _runtimeCoordinator = runtimeCoordinator;
        _logger = logger;
        _isEffectiveAdmin = isEffectiveAdmin;
    }

    public async Task<IpcResponse> HandleGuiCommandAsync(
        string requestId,
        GuiCommandRequest? guiReq,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (guiReq is null || string.IsNullOrWhiteSpace(guiReq.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string action = guiReq.Action?.Trim().ToLowerInvariant() ?? string.Empty;
        if (string.IsNullOrEmpty(action))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "GuiCommand.Action is required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string? normalizedUacOp = null;
        if (action == GuiActions.Uac)
        {
            normalizedUacOp = guiReq.UacOperation?.Trim().ToLowerInvariant();
            if (normalizedUacOp is not (GuiUacOperations.Status or GuiUacOperations.Approve or GuiUacOperations.Deny))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: "GuiCommand.UacOperation must be 'status', 'approve', or 'deny'.",
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }
        }

        (ActiveSandboxSession? session, IpcResponse? sessionErr) = await TryResolveAuthorizedRunningSessionAsync(
            requestId,
            guiReq.SandboxId.Trim(),
            caller,
            cancellationToken).ConfigureAwait(false);
        if (sessionErr is not null || session is null)
        {
            return sessionErr!;
        }

        // Template maintenance sandboxes (maint-*) require admin authorization even if caller matched owner SID.
        if (session.IsTemplateMaintenance && !_isEffectiveAdmin(caller))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
                ErrorCode: IpcErrorCodes.ElevationRequired);
        }

        // Fail closed on bidirectional clipboard paste conflict before forwarding into the VM.
        ClipboardMode effectiveClipboard = session.EffectiveRedirection.Clipboard;
        if (action == GuiActions.Type
            && string.Equals(guiReq.Method?.Trim(), GuiInputMethods.Paste, StringComparison.OrdinalIgnoreCase)
            && effectiveClipboard == ClipboardMode.Bidirectional
            && !guiReq.AllowClipboardSync)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Clipboard paste is blocked for sandbox '{session.Name}' because bidirectional clipboard sync is enabled. "
                    + "Use default Unicode typing or pass --allow-clipboard-sync to override.",
                ErrorCode: IpcErrorCodes.ClipboardPolicyConflict);
        }

        IpcResponse? channelErr = await EnsureAuthenticatedGuiChannelAsync(
            requestId,
            session,
            cancellationToken).ConfigureAwait(false);
        if (channelErr is not null)
        {
            return channelErr;
        }

        if (!session.TryAcquireExecScope(cancellationToken, out SessionExecScope? execScope) || execScope is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        using (execScope)
        {
            IReadOnlyList<string> excludedPrefixes = GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                session.Template,
                session.BaseImage,
                session.HookStagingDirectory);

            GuiCommandRequest enriched = guiReq with
            {
                SandboxId = session.SandboxId,
                Action = action,
                UacOperation = normalizedUacOp ?? guiReq.UacOperation,
                EffectiveClipboardMode = effectiveClipboard,
                ExcludedGuestPrefixes = excludedPrefixes,
                GuestProfilePath = session.GuestUserProfilePath,
            };

            if (action == GuiActions.Wait)
            {
                return await HandleWaitLoopAsync(
                    requestId,
                    session,
                    enriched,
                    execScope.Token,
                    cancellationToken).ConfigureAwait(false);
            }

            bool requiresActionGate = IsMutatingGuiAction(action, normalizedUacOp);
            bool gateAcquired = false;

            try
            {
                if (requiresActionGate)
                {
                    await session.GuiActionGate.WaitAsync(execScope.Token).ConfigureAwait(false);
                    gateAcquired = true;
                }

                int timeoutSec = Math.Clamp(
                    enriched.TimeoutSeconds ?? DefaultActionTimeoutSeconds,
                    5,
                    MaxActionTimeoutSeconds);

                GuestControlResponse guestResp = await _guestControlClient
                    .SendGuiCommandAsync(
                        session.RuntimeVmId,
                        enriched,
                        TimeSpan.FromSeconds(timeoutSec),
                        execScope.Token)
                    .ConfigureAwait(false);

                return ConvertGuestResponse(requestId, session, guestResp);
            }
            catch (OperationCanceledException) when (execScope.Token.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }
            catch (TimeoutException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.Timeout);
            }
            catch (Exception ex) when (ex is SocketException or IOException or UnauthorizedAccessException)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: $"GUI command failed communicating with sandbox '{session.Name}': {ex.Message}",
                    ErrorCode: IpcErrorCodes.GuiHelperUnavailable);
            }
            finally
            {
                if (gateAcquired)
                {
                    session.GuiActionGate.Release();
                }
            }
        }
    }

    private async Task<IpcResponse> HandleWaitLoopAsync(
        string requestId,
        ActiveSandboxSession session,
        GuiCommandRequest request,
        CancellationToken scopeToken,
        CancellationToken callerCancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.WaitWindowTitle)
            && string.IsNullOrWhiteSpace(request.WaitElementName)
            && string.IsNullOrWhiteSpace(request.WaitAutomationId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "'gui wait' requires at least one condition: --window-title, --name, or --automation-id.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        int timeoutSeconds = Math.Clamp(
            request.TimeoutSeconds ?? DefaultWaitTimeoutSeconds,
            MinWaitTimeoutSeconds,
            MaxWaitTimeoutSeconds);
        TimeSpan totalTimeout = TimeSpan.FromSeconds(timeoutSeconds);
        long startedAt = Stopwatch.GetTimestamp();

        GuiCommandRequest probeRequest = request with
        {
            Action = GuiActions.WaitProbe,
            TimeoutSeconds = 5,
        };

        while (!scopeToken.IsCancellationRequested)
        {
            TimeSpan elapsed = Stopwatch.GetElapsedTime(startedAt);
            TimeSpan remaining = totalTimeout - elapsed;
            if (remaining <= TimeSpan.Zero)
            {
                break;
            }

            TimeSpan probeTimeout = remaining < s_waitProbeRpcTimeout ? remaining : s_waitProbeRpcTimeout;
            if (probeTimeout < TimeSpan.FromMilliseconds(500))
            {
                probeTimeout = TimeSpan.FromMilliseconds(500);
            }

            try
            {
                GuestControlResponse probeResp = await _guestControlClient
                    .SendGuiCommandAsync(session.RuntimeVmId, probeRequest, probeTimeout, scopeToken)
                    .ConfigureAwait(false);

                if (!probeResp.Success)
                {
                    // Immediately abort on non-transient precondition or policy errors.
                    if (probeResp.ErrorCode is IpcErrorCodes.GuiSessionNotActive
                        or IpcErrorCodes.DesktopLocked
                        or IpcErrorCodes.InvalidArgument
                        or IpcErrorCodes.AccessDenied)
                    {
                        return ConvertGuestResponse(requestId, session, probeResp);
                    }
                }
                else if (probeResp.GuiResult is { Matched: true } matchedResult)
                {
                    GuiCommandResponse finalResult = matchedResult with
                    {
                        SandboxId = session.SandboxId,
                        SandboxName = session.Name,
                        Action = GuiActions.Wait,
                        DurationMs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds,
                    };

                    return new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        GuiResult: finalResult);
                }
            }
            catch (OperationCanceledException) when (scopeToken.IsCancellationRequested && !callerCancellationToken.IsCancellationRequested)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }
            catch (Exception ex) when (ex is TimeoutException or SocketException or IOException)
            {
                // Transient poll failure; retry until overall wait deadline.
            }

            TimeSpan postElapsed = Stopwatch.GetElapsedTime(startedAt);
            TimeSpan postRemaining = totalTimeout - postElapsed;
            if (postRemaining <= TimeSpan.Zero)
            {
                break;
            }

            TimeSpan delay = postRemaining < s_waitPollInterval ? postRemaining : s_waitPollInterval;
            try
            {
                await Task.Delay(delay, scopeToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (scopeToken.IsCancellationRequested && !callerCancellationToken.IsCancellationRequested)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }
        }

        callerCancellationToken.ThrowIfCancellationRequested();
        if (scopeToken.IsCancellationRequested)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        return new IpcResponse(
            requestId,
            Success: false,
            ErrorMessage: string.Create(
                CultureInfo.InvariantCulture,
                $"Timed out after {timeoutSeconds}s waiting for GUI condition in sandbox '{session.Name}'."),
            ErrorCode: IpcErrorCodes.Timeout);
    }

    private async Task<(ActiveSandboxSession? Session, IpcResponse? Error)> TryResolveAuthorizedRunningSessionAsync(
        string requestId,
        string sandboxId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (!_runtimeCoordinator.TryGetRunningSession(sandboxId, out ActiveSandboxSession? session) || session is null)
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? persisted = null;
            for (int i = 0; i < state.Sandboxes.Count; i++)
            {
                if (string.Equals(state.Sandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    persisted = state.Sandboxes[i];
                    break;
                }
            }

            if (persisted is not null)
            {
                if (!HostEnvironmentService.IsCallerAuthorizedForResource(caller, persisted.OwnerSid, _isEffectiveAdmin(caller)))
                {
                    return (null, new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
                        ErrorCode: IpcErrorCodes.ElevationRequired));
                }

                return (null, new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", persisted.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed));
            }

            return (null, new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", sandboxId),
                ErrorCode: IpcErrorCodes.NotFound));
        }

        if (!_runtimeCoordinator.IsAuthorizedForSessionInternal(caller, session))
        {
            if (!_isEffectiveAdmin(caller))
            {
                return (null, new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
                    ErrorCode: IpcErrorCodes.ElevationRequired));
            }

            return (null, new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: IpcErrorCodes.AccessDenied));
        }

        if (session.AgentHealth != GuestAgentHealth.Healthy)
        {
            return (null, new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed));
        }

        return (session, null);
    }

    private async Task<IpcResponse?> EnsureAuthenticatedGuiChannelAsync(
        string requestId,
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        if (!_guestControlClient.HasVmSessionKey(session.RuntimeVmId))
        {
            byte[]? bootstrapped = await _guestControlClient
                .TryBootstrapSessionKeyAsync(session.RuntimeVmId, cancellationToken)
                .ConfigureAwait(false);
            if (bootstrapped is null && !_guestControlClient.HasVmSessionKey(session.RuntimeVmId))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestSessionKeyRequired", session.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }
        }

        bool? cachedSupport = session.TryGetCachedSupportsGuiAutomation();
        if (cachedSupport == true)
        {
            return null;
        }

        if (cachedSupport == false)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"GuestAgent inside sandbox '{session.Name}' does not support GUI automation. Restart the sandbox to refresh GuestAgent.",
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        GuestAgentIdentity identity = await _guestControlClient
            .PingIdentityAsync(session.RuntimeVmId, cancellationToken)
            .ConfigureAwait(false);

        if (!identity.Ready)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        session.CacheSupportsGuiAutomation(identity.AgentInstanceId, identity.SupportsGuiAutomation);
        if (!identity.SupportsGuiAutomation)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"GuestAgent inside sandbox '{session.Name}' does not support GUI automation. Restart the sandbox to refresh GuestAgent.",
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        return null;
    }

    private static IpcResponse ConvertGuestResponse(
        string requestId,
        ActiveSandboxSession session,
        GuestControlResponse guestResp)
    {
        if (!guestResp.Success)
        {
            return new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: guestResp.ErrorMessage ?? $"GUI command failed in sandbox '{session.Name}'.",
                ErrorCode: GuestControlClient.SanitizeGuestErrorCode(guestResp.ErrorCode, IpcErrorCodes.InternalError));
        }

        GuiCommandResponse? enriched = guestResp.GuiResult is not null
            ? guestResp.GuiResult with
            {
                SandboxId = session.SandboxId,
                SandboxName = session.Name,
            }
            : null;

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            GuiResult: enriched);
    }

    private static bool IsMutatingGuiAction(string action, string? uacOperation)
    {
        if (action == GuiActions.Uac)
        {
            return uacOperation is GuiUacOperations.Approve or GuiUacOperations.Deny;
        }

        return action is GuiActions.Window
            or GuiActions.Launch
            or GuiActions.Click
            or GuiActions.Drag
            or GuiActions.Scroll
            or GuiActions.Type
            or GuiActions.Key;
    }
}
