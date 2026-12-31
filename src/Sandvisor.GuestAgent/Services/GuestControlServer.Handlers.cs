using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.GuestAgent.Gui;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.GuestAgent.WinFsp;

namespace Sandvisor.GuestAgent.Services;

public sealed partial class GuestControlServer
{
    private GuestControlResponse HandlePing(string requestId)
    {
        _guiBroker.ResetActiveLeaseClockOnPing();
        (int activeCount, bool exited) = _processLifecycle.ReadProcessState();
        string? guestUserProfilePath = ResolveGuestUserProfilePathForPing();
        Func<bool?>? interactiveSessionProbe = InteractiveSessionProbeOverride ?? _interactiveSessionProbeOverride;
        bool? hasInteractiveUserSession;
        bool? interactiveSessionDisconnected;
        if (interactiveSessionProbe is not null)
        {
            hasInteractiveUserSession = interactiveSessionProbe();
            interactiveSessionDisconnected = InteractiveSessionDisconnectedProbeOverride?.Invoke();
        }
        else if (IsGuestServiceRuntime)
        {
            bool found = GuestWtsSessionHelper.TryFindLoggedOnUserSession(
                expectedUsername: null,
                out _,
                out bool isActive);
            hasInteractiveUserSession = found;
            interactiveSessionDisconnected = found && !isActive;
        }
        else
        {
            hasInteractiveUserSession = null;
            interactiveSessionDisconnected = InteractiveSessionDisconnectedProbeOverride?.Invoke();
        }

        bool? rdpListenerReady = RdpListenerProbeOverride is not null
            ? RdpListenerProbeOverride()
            : (IsGuestServiceRuntime
                ? !IsWindowsSetupInProgress() && GuestRdpBridge.IsPortListening(_rdpTargetPort)
                : null);

        bool osShutdownPending = Volatile.Read(ref _osShutdownPending) != 0;
        (IReadOnlyList<string>? guestInstalledLanguages, string? guestDefaultKeyboardLayout) =
            ReadGuestLanguageEnvironmentBestEffort();

        return new GuestControlResponse(
            RequestId: requestId,
            Success: true,
            ActiveProcessCount: activeCount,
            ProcessTreeExited: exited,
            GuestAgentVersion: AgentVersion,
            AgentSha256: AgentSha256,
            AgentInstanceId: _agentInstanceId,
            AuthProtocolVersion: _sessionKeyStore is not null ? HvSocketChannelAuth.ProtocolVersion : null,
            SupportsAuthenticatedVirtualPlan9: true,
            SupportsStreamingDirectoryCopy: true,
            GuestUserProfilePath: guestUserProfilePath,
            SupportsExecStream: true,
            ActiveExecCount: _commandExecutor.ActiveExecCount,
            SupportsGuiAutomation: true,
            HasInteractiveUserSession: hasInteractiveUserSession,
            RdpListenerReady: rdpListenerReady,
            InteractiveSessionDisconnected: interactiveSessionDisconnected,
            SupportsTelemetryStream: true,
            SupportsApiHooking: true,
            OsShutdownPending: osShutdownPending ? true : null,
            GuestInstalledLanguages: guestInstalledLanguages,
            GuestDefaultKeyboardLayout: guestDefaultKeyboardLayout,
            SupportsRuntimeMetrics: true);
    }

    private GuestControlResponse HandleGetRuntimeMetrics(GuestControlRequest request)
    {
        GuestRuntimeMetricsSnapshot snapshot = GuestRuntimeMetricsCollector.Sample(
            skipNetworkConnections: request.SkipNetworkConnections == true);

        return new GuestControlResponse(
            RequestId: request.RequestId ?? string.Empty,
            Success: true,
            AgentInstanceId: _agentInstanceId,
            SupportsRuntimeMetrics: true,
            RuntimeMetrics: snapshot);
    }

    internal static (IReadOnlyList<string>? InstalledLanguages, string? DefaultKeyboardLayout)
        ReadGuestLanguageEnvironmentBestEffort()
    {
        if (!OperatingSystem.IsWindows())
        {
            return (null, null);
        }

        var languages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? defaultLayout = null;

        try
        {
            using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using RegistryKey? muiKey = hklm.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\MUI\UILanguages",
                writable: false);
            if (muiKey is not null)
            {
                foreach (string subKeyName in muiKey.GetSubKeyNames())
                {
                    if (!string.IsNullOrWhiteSpace(subKeyName))
                    {
                        languages.Add(subKeyName.Trim());
                    }
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Best-effort guest language probe.
        }

        try
        {
            using RegistryKey hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
            foreach (string sidName in hku.GetSubKeyNames())
            {
                if (!sidName.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)
                    || sidName.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                try
                {
                    using RegistryKey? profileLangKey = hku.OpenSubKey(
                        $@"{sidName}\Control Panel\International\User Profile",
                        writable: false);
                    if (profileLangKey?.GetValue("Languages") is string[] userLanguages)
                    {
                        for (int i = 0; i < userLanguages.Length; i++)
                        {
                            if (!string.IsNullOrWhiteSpace(userLanguages[i]))
                            {
                                languages.Add(userLanguages[i].Trim());
                            }
                        }
                    }

                    if (defaultLayout is null)
                    {
                        using RegistryKey? preloadKey = hku.OpenSubKey(
                            $@"{sidName}\Keyboard Layout\Preload",
                            writable: false);
                        if (preloadKey?.GetValue("1") is string rawUserLayout
                            && TryNormalizeKeyboardLayoutId(rawUserLayout, out string normalizedUserLayout))
                        {
                            defaultLayout = normalizedUserLayout;
                        }
                    }
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
                {
                    // Skip unreadable user hive.
                }
            }

            if (defaultLayout is null)
            {
                using RegistryKey? defaultPreloadKey = hku.OpenSubKey(
                    @".DEFAULT\Keyboard Layout\Preload",
                    writable: false);
                if (defaultPreloadKey?.GetValue("1") is string rawDefaultLayout
                    && TryNormalizeKeyboardLayoutId(rawDefaultLayout, out string normalizedDefaultLayout))
                {
                    defaultLayout = normalizedDefaultLayout;
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Best-effort user hive language probe.
        }

        IReadOnlyList<string>? languageList = languages.Count > 0 ? [.. languages] : null;
        return (languageList, defaultLayout ?? "00000409");
    }

    private static bool TryNormalizeKeyboardLayoutId(string? raw, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length != 8)
        {
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            bool isHex = (c >= '0' && c <= '9')
                || (c >= 'a' && c <= 'f')
                || (c >= 'A' && c <= 'F');
            if (!isHex)
            {
                return false;
            }
        }

        normalized = trimmed.ToUpperInvariant();
        return true;
    }

    private static bool IsWindowsSetupInProgress()
    {
        try
        {
            using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using RegistryKey? setupKey = hklm.OpenSubKey(@"SYSTEM\Setup", writable: false);
            if (setupKey is null)
            {
                return false;
            }

            if (setupKey.GetValue("SystemSetupInProgress") is int systemSetup && systemSetup != 0)
            {
                return true;
            }

            if (setupKey.GetValue("OOBEInProgress") is int oobe && oobe != 0)
            {
                return true;
            }

            return false;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return false;
        }
    }

    private async Task<GuestControlResponse> HandleGuiCommandAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.GuiCommand is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "GuiCommand payload is required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        return await _guiBroker
            .HandleGuiCommandAsync(request.RequestId, request.GuiCommand, cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task<GuestControlResponse> HandlePrepareForSaveStateAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        await _guiBroker.PrepareForSaveStateAsync(cancellationToken).ConfigureAwait(false);
        return new GuestControlResponse(requestId, Success: true);
    }

    private GuestControlResponse HandleBootstrapSessionKey(GuestControlRequest request)
    {
        if (_sessionKeyStore is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Session key authentication is not enabled on this GuestAgent instance.");
        }

        if (string.IsNullOrWhiteSpace(request.SessionKeyBase64))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "SessionKeyBase64 is required for BootstrapSessionKey.");
        }

        byte[] keyBytes;
        try
        {
            keyBytes = Convert.FromBase64String(request.SessionKeyBase64.Trim());
        }
        catch (FormatException)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "SessionKeyBase64 is not valid Base64.");
        }

        if (keyBytes.Length != HvSocketChannelAuth.SessionKeyBytes)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Session key must be {HvSocketChannelAuth.SessionKeyBytes} bytes.");
        }

        if (!_sessionKeyStore.TryInitializeKey(keyBytes))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "GuestAgent session key has already been bootstrapped and locked.");
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            GuestAgentVersion: AgentVersion,
            AgentSha256: AgentSha256,
            AgentInstanceId: _agentInstanceId,
            AuthProtocolVersion: HvSocketChannelAuth.ProtocolVersion,
            SupportsAuthenticatedVirtualPlan9: true,
            SupportsStreamingDirectoryCopy: true,
            SupportsExecStream: true);
    }

    private GuestControlResponse HandleConfigureClipboardPolicy(GuestControlRequest request)
    {
        if (!request.RestrictGuestToHostClipboard.HasValue)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "RestrictGuestToHostClipboard is required for ConfigureClipboardPolicy.");
        }

        if (IsGuestServiceRuntime)
        {
            try
            {
                bool changed;
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                {
                    changed = ApplyClipboardPolicyToHive(hklm, request.RestrictGuestToHostClipboard.Value);
                }

                if (changed)
                {
                    TryRecycleRdpClipInActiveSessionBestEffort();
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message);
            }
        }

        return new GuestControlResponse(request.RequestId, Success: true);
    }

    private GuestControlResponse HandleConfigureWindowsSecurityPolicy(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (!request.DisableWindowsSecurity.HasValue)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "DisableWindowsSecurity is required for ConfigureWindowsSecurityPolicy.");
        }

        bool? tamperProtectionActive = null;
        if (IsGuestServiceRuntime)
        {
            try
            {
                GuestBackgroundHardening.WindowsSecurityPolicyApplyResult result =
                    GuestBackgroundHardening.ApplyWindowsSecurityPolicyLiveBestEffort(
                        SandvisorConstants.DefaultGuestUsername,
                        request.DisableWindowsSecurity.Value,
                        _telemetryCollector,
                        cancellationToken);
                tamperProtectionActive = result.TamperProtectionActive;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message);
            }
        }

        return new GuestControlResponse(
            request.RequestId,
            Success: true,
            TamperProtectionActive: tamperProtectionActive);
    }

    private unsafe void TryRecycleRdpClipInActiveSessionBestEffort()
    {
        if (!OperatingSystem.IsWindows()
            || !GuestWtsSessionHelper.TryFindLoggedOnUserSession(expectedUsername: null, out uint activeSessionId))
        {
            return;
        }

        string expectedRdpClipPath = Path.Combine(Environment.SystemDirectory, "rdpclip.exe");
        int terminatedCount = 0;

        using SafeKernelHandle snapshot = GuestSystemNative.CreateToolhelp32Snapshot(
            GuestSystemNative.Th32csSnapProcess,
            0u);
        if (snapshot.IsInvalid)
        {
            return;
        }

        GuestSystemNative.ProcessEntry32W entry = default;
        entry.DwSize = (uint)sizeof(GuestSystemNative.ProcessEntry32W);
        if (!GuestSystemNative.Process32FirstW(snapshot, ref entry))
        {
            return;
        }

        char[] imagePathBuffer = new char[512];
        do
        {
            string exeName = new(entry.SzExeFile);
            if (!string.Equals(exeName, "rdpclip.exe", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!GuestSystemNative.ProcessIdToSessionId(entry.Th32ProcessId, out uint procSessionId)
                || procSessionId != activeSessionId)
            {
                continue;
            }

            using SafeKernelHandle procHandle = GuestSystemNative.OpenProcess(
                GuestSystemNative.ProcessQueryLimitedInformation
                    | GuestSystemNative.ProcessTerminate
                    | GuestSystemNative.Synchronize,
                inheritHandle: false,
                entry.Th32ProcessId);
            if (procHandle.IsInvalid)
            {
                continue;
            }

            uint charCount = (uint)imagePathBuffer.Length;
            bool gotImageName;
            fixed (char* ptr = imagePathBuffer)
            {
                gotImageName = GuestSystemNative.QueryFullProcessImageNameW(procHandle, 0u, ptr, ref charCount);
            }

            if (!gotImageName || charCount == 0)
            {
                continue;
            }

            string fullImagePath = new(imagePathBuffer, 0, (int)charCount);
            if (!string.Equals(fullImagePath, expectedRdpClipPath, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (GuestSystemNative.TerminateProcess(procHandle, 0u))
            {
                _ = GuestSystemNative.WaitForSingleObject(procHandle, 2_000u);
                terminatedCount++;
            }
        }
        while (GuestSystemNative.Process32NextW(snapshot, ref entry));

        // Only relaunch when an active rdpclip.exe instance was recycled so we never spawn an
        // orphan process in a session without clipboard redirection active.
        if (terminatedCount > 0)
        {
            _ = GuestWtsSessionHelper.TryLaunchStandardUserProcessInSession(
                activeSessionId,
                expectedRdpClipPath,
                Environment.SystemDirectory);
        }
    }

    private async Task<GuestControlResponse> HandleMountPlan9ShareAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.ShareAccessName))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ShareAccessName is required for MountPlan9Share.");
        }

        if (string.IsNullOrWhiteSpace(request.MountPoint))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "MountPoint is required for MountPlan9Share.");
        }

        if (TryCreateProfileInitializationFailureResponse(request.RequestId, request.MountPoint) is GuestControlResponse profileError)
        {
            return profileError;
        }

        ReadOnlyMemory<byte>? virtualPlan9SessionKey = null;
        if (request.UseVirtualPlan9Auth)
        {
            if (!request.ReadOnly)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: "Authenticated virtual Plan 9 shares must be mounted read-only.");
            }

            if (_sessionKeyStore is null || !_sessionKeyStore.TryGetKey(out byte[]? sessionKey))
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: "Virtual Plan 9 authentication requires an initialized guest session key.");
            }

            virtualPlan9SessionKey = sessionKey;
        }

        uint port = request.Plan9Port == 0 ? SandvisorConstants.Plan9Port : request.Plan9Port;
        Plan9MountEntry mount = await _mountManager.MountAsync(
            request.ShareAccessName,
            request.MountPoint,
            request.ReadOnly,
            port,
            virtualPlan9SessionKey,
            cancellationToken).ConfigureAwait(false);

        _telemetryCollector.RegisterLiveMountPoint(mount.MountPoint);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: mount.MountPoint);
    }

    private async Task<GuestControlResponse> HandleUnmountPlan9ShareAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        string? shareOrMount = !string.IsNullOrWhiteSpace(request.ShareAccessName)
            ? request.ShareAccessName
            : request.MountPoint;

        if (string.IsNullOrWhiteSpace(shareOrMount))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ShareAccessName or MountPoint is required for UnmountPlan9Share.");
        }

        string? mountPointToUnregister = !string.IsNullOrWhiteSpace(request.MountPoint)
            ? request.MountPoint
            : null;

        if (mountPointToUnregister is null)
        {
            IReadOnlyList<Plan9MountEntry> activeMounts = await _mountManager
                .GetActiveMountsAsync(cancellationToken)
                .ConfigureAwait(false);
            for (int i = 0; i < activeMounts.Count; i++)
            {
                if (string.Equals(activeMounts[i].ShareAccessName, shareOrMount, StringComparison.OrdinalIgnoreCase))
                {
                    mountPointToUnregister = activeMounts[i].MountPoint;
                    break;
                }
            }
        }

        bool unmounted = await _mountManager.UnmountAsync(shareOrMount, cancellationToken).ConfigureAwait(false);
        if (!unmounted)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Plan 9 share '{shareOrMount}' is not currently mounted.");
        }

        if (!string.IsNullOrWhiteSpace(mountPointToUnregister))
        {
            _telemetryCollector.UnregisterMountPoint(mountPointToUnregister);
        }

        return new GuestControlResponse(request.RequestId, Success: true);
    }

    private string? ResolveGuestUserProfilePathForPing()
    {
        if (_resolveGuestUserProfilePathOverride is not null)
        {
            return _resolveGuestUserProfilePathOverride();
        }

        return IsGuestServiceRuntime
            ? GuestProfileInitializer.TryGetResolvedProfilePath(SandvisorConstants.DefaultGuestUsername)
            : null;
    }

    private GuestControlResponse? TryCreateProfileInitializationFailureResponse(string requestId, string guestPath)
    {
        GuestProfileEnsureResult profileResult;
        if (_ensureUserProfileForPathOverride is not null)
        {
            profileResult = _ensureUserProfileForPathOverride(guestPath);
        }
        else if (IsGuestServiceRuntime)
        {
            profileResult = GuestProfileInitializer.EnsureUserProfileForPath(guestPath, _logger);
        }
        else
        {
            return null;
        }

        if (profileResult.Status != GuestProfileEnsureStatus.Failed)
        {
            return null;
        }

        return new GuestControlResponse(
            requestId,
            Success: false,
            ErrorMessage: string.Create(
                CultureInfo.InvariantCulture,
                $"Failed to initialize guest user profile before writing '{guestPath}' (error=0x{profileResult.ErrorCode:X8})."));
    }

    private GuestControlResponse HandleGetActiveProcesses(string requestId)
    {
        (int activeCount, bool exited) = _processLifecycle.ReadProcessState();
        bool osShutdownPending = Volatile.Read(ref _osShutdownPending) != 0;
        if (osShutdownPending)
        {
            _ = _osShutdownPollObservedTcs.TrySetResult(true);
        }

        return new GuestControlResponse(
            RequestId: requestId,
            Success: true,
            ActiveProcessCount: activeCount,
            ProcessTreeExited: exited,
            AgentInstanceId: _agentInstanceId,
            ActiveExecCount: _commandExecutor.ActiveExecCount,
            OsShutdownPending: osShutdownPending ? true : null);
    }

    internal void MarkOsShutdownPendingFromRailHint()
    {
        Volatile.Write(ref _osShutdownPending, 1);
        _processLifecycle.MarkOsShutdownPending();

        if (Volatile.Read(ref _hostRequestedShutdown) == 0
            && Volatile.Read(ref _activeTelemetryStreamCount) > 0)
        {
            _telemetryCollector.RequestOsShutdownDyingGasp();
        }
    }

    public async Task NotifyOsShutdownAndDrainAsync(CancellationToken cancellationToken = default)
    {
        Volatile.Write(ref _osShutdownPending, 1);
        _processLifecycle.MarkOsShutdownPending();

        // When the host already initiated graceful Stop via ShutdownGuest, Plan 9 shares were already
        // flushed/unmounted and the host already expects shutdown; return immediately to preserve stop speed.
        if (Volatile.Read(ref _hostRequestedShutdown) != 0)
        {
            return;
        }

        int activeTelemetryStreams = Volatile.Read(ref _activeTelemetryStreamCount);
        if (_logger is not null)
        {
            GuestControlServerLog.GuestOsShutdownDetected(_logger, activeTelemetryStreams);
        }

        if (activeTelemetryStreams > 0)
        {
            _telemetryCollector.RequestOsShutdownDyingGasp();
            TimeSpan streamDrainTimeout = OsShutdownDrainStreamTimeoutOverride ?? TimeSpan.FromMilliseconds(1500);
            await WaitForAnyShutdownDeliveryAsync(
                _osShutdownStreamAckTcs.Task,
                _osShutdownPollObservedTcs.Task,
                streamDrainTimeout,
                cancellationToken).ConfigureAwait(false);
        }
        else
        {
            TimeSpan pollDrainTimeout = OsShutdownDrainPollTimeoutOverride ?? TimeSpan.FromMilliseconds(2000);
            await WaitForSingleShutdownDeliveryAsync(
                _osShutdownPollObservedTcs.Task,
                pollDrainTimeout,
                cancellationToken).ConfigureAwait(false);
        }

        if (cancellationToken.IsCancellationRequested)
        {
            return;
        }

        using var flushCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        flushCts.CancelAfter(TimeSpan.FromMilliseconds(500));
        try
        {
            if (OsShutdownFlushActionOverride is not null)
            {
                await OsShutdownFlushActionOverride(flushCts.Token).ConfigureAwait(false);
            }
            else if (IsGuestServiceRuntime)
            {
                await _mountManager.FlushAllAsync(flushCts.Token).ConfigureAwait(false);
                await Task.Run(FlushSystemVolumeAndRegistryBestEffort, flushCts.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Best-effort bounded flush during OS shutdown.
        }
        catch (Exception ex) when (ex is IOException or Win32Exception or UnauthorizedAccessException)
        {
            // Best-effort bounded flush during OS shutdown.
        }
    }

    private static async Task WaitForAnyShutdownDeliveryAsync(
        Task<bool> first,
        Task<bool> second,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        if (first.IsCompleted || second.IsCompleted || timeout <= TimeSpan.Zero)
        {
            return;
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);
        try
        {
            _ = await Task.WhenAny(first, second, Task.Delay(Timeout.Infinite, timeoutCts.Token))
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static async Task WaitForSingleShutdownDeliveryAsync(
        Task<bool> signalTask,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        if (signalTask.IsCompleted || timeout <= TimeSpan.Zero)
        {
            return;
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);
        try
        {
            _ = await signalTask.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static async Task WatchClientDisconnectAsync(
        Stream stream,
        Action onDisconnected,
        CancellationToken stopWatchingToken)
    {
        byte[] probe = new byte[1];
        try
        {
            while (!stopWatchingToken.IsCancellationRequested)
            {
                int read = await stream.ReadAsync(probe.AsMemory(0, 1), stopWatchingToken).ConfigureAwait(false);
                if (read == 0)
                {
                    onDisconnected();
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            if (!stopWatchingToken.IsCancellationRequested)
            {
                onDisconnected();
            }
        }
    }

    private async Task<GuestControlResponse> HandleEnsureWinGetReadyAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.WinGetBootstrap is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "WinGetBootstrap payload is required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        GuestWinGetReadyResult result = await _softwareManager
            .EnsureWinGetReadyAsync(request.WinGetBootstrap, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: result.IsReady,
            ErrorMessage: result.IsReady ? null : (result.DiagnosticMessage ?? "WinGet could not be initialized in the guest."),
            WinGetReady: result);
    }

    private async Task<GuestControlResponse> HandleRunWinGetPackageOpAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.SoftwareOp is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "SoftwareOp payload is required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        GuestSoftwareOpResult result = await _softwareManager
            .RunWinGetPackageOpAsync(request.SoftwareOp, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: result.Succeeded,
            ErrorMessage: result.Succeeded ? null : result.DiagnosticTail,
            ErrorCode: result.ErrorCode,
            SoftwareOpResult: result);
    }

    private async Task<GuestControlResponse> HandleScanInstalledSoftwareAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.SoftwareScan is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "SoftwareScan payload is required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        GuestInstalledSoftwareScanResult result = await _softwareManager
            .ScanInstalledSoftwareAsync(request.SoftwareScan, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            InstalledSoftwareScan: result);
    }

    private async Task<GuestControlResponse> HandleResolveAppLaunchTargetAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.ResolveAppLaunch is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ResolveAppLaunch payload is required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        ResolveGuestAppLaunchResult result = await _softwareManager
            .ResolveAppLaunchTargetAsync(request.ResolveAppLaunch, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedAppLaunch: result);
    }

    private GuestControlResponse HandleGetTelemetry(GuestControlRequest request)
    {
        int[]? activeJobPids = _processLifecycle.GetActiveJobProcessIdsSnapshot();

        if (activeJobPids is { Length: > 0 })
        {
            _telemetryCollector.ReconcileJobTrackedProcesses(activeJobPids);
        }

        long afterSequence = Math.Max(0L, request.AfterSequence ?? 0L);
        GuestTelemetryBatch batch = _telemetryCollector.DrainOrGetSince(
            afterSequence,
            _agentInstanceId,
            request.AfterProcessRevision);
        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            Telemetry: batch,
            AgentInstanceId: _agentInstanceId);
    }

    private GuestControlResponse HandleDeployHookBinaries(GuestControlRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.HookArchitecture))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "HookArchitecture ('x64' or 'x86') is required for DeployHookBinaries.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (string.IsNullOrWhiteSpace(request.ContentBase64))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ContentBase64 is required for DeployHookBinaries.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        byte[] binaryBytes;
        try
        {
            binaryBytes = Convert.FromBase64String(request.ContentBase64);
        }
        catch (FormatException ex)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Invalid ContentBase64 payload: {ex.Message}",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        try
        {
            StagedHookBinaryInfo? staged = _apiHookManager.StageHookBinaryChunk(
                request.HookArchitecture,
                binaryBytes,
                request.FileOffset,
                request.IsFinalChunk,
                request.ExpectedSha256,
                request.HookStagingDirectory,
                request.HookStagedFileName);

            _pathInspector.AddExcludedInfrastructureDirectory(_apiHookManager.ActiveHookStagingDirectory);
            _telemetryCollector.SetHookStagingDirectory(_apiHookManager.ActiveHookStagingDirectory);

            if (staged is null)
            {
                return new GuestControlResponse(
                    RequestId: request.RequestId,
                    Success: true,
                    TotalFileBytes: request.FileOffset + binaryBytes.Length);
            }

            return new GuestControlResponse(
                RequestId: request.RequestId,
                Success: true,
                ResolvedGuestPath: staged.StagedPath,
                FileSha256: staged.Sha256,
                TotalFileBytes: staged.SizeBytes);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidDataException)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }
    }

    private GuestControlResponse HandleConfigureTelemetry(GuestControlRequest request)
    {
        if (request.ResetTelemetry == true)
        {
            _telemetryCollector.ResetBufferedTelemetryForNewSession();
        }

        if (request.WatchLaunchPaths is { Count: > 0 })
        {
            _telemetryCollector.AddWatchedLaunchPaths(request.WatchLaunchPaths);
        }

        if (request.WatchPersistentPaths is { Count: > 0 })
        {
            _telemetryCollector.AddWatchedPersistentPaths(request.WatchPersistentPaths);
        }

        if (request.WatchServiceNames is { Count: > 0 } || request.WatchScheduledTaskNames is { Count: > 0 })
        {
            _telemetryCollector.AddWatchedPersistenceTargets(
                request.WatchServiceNames,
                request.WatchScheduledTaskNames);
        }

        if (request.TrackInteractiveShellChildren.HasValue)
        {
            _telemetryCollector.SetTrackInteractiveShellChildren(request.TrackInteractiveShellChildren.Value);
        }

        if (request.TelemetryEnabled.HasValue)
        {
            _telemetryCollector.SetTelemetryEnabled(request.TelemetryEnabled.Value);
        }

        if (request.EnableApiHooking.HasValue)
        {
            _apiHookManager.SetEnabled(request.EnableApiHooking.Value);
        }

        bool hasPersistenceSeeds = request.WatchPersistentPaths is { Count: > 0 }
            || request.WatchServiceNames is { Count: > 0 }
            || request.WatchScheduledTaskNames is { Count: > 0 };
        if (request.ResetTelemetry != true
            && _telemetryCollector.IsTelemetryEnabled
            && (request.TelemetryEnabled == true || hasPersistenceSeeds))
        {
            _telemetryCollector.RetroactivelyAdoptMatchingBootProcesses();
        }

        if (request.DebugLoggingEnabled is bool debugLoggingEnabled)
        {
            _diagnosticRingBuffer?.SetDebugEnabled(debugLoggingEnabled);
        }

        if (_logger is not null)
        {
            GuestControlServerLog.TelemetryConfigured(
                _logger,
                _telemetryCollector.IsTelemetryEnabled,
                _telemetryCollector.TrackInteractiveShellChildren,
                request.WatchLaunchPaths?.Count ?? 0,
                _diagnosticRingBuffer?.IsDebugEnabled ?? false);
        }

        return new GuestControlResponse(request.RequestId, Success: true);
    }

    private async Task HandleTelemetryStreamAsync(
        GuestControlRequest request,
        Stream stream,
        CancellationToken cancellationToken)
    {
        const int StreamBatchEventCap = 1_000;
        TimeSpan flushInterval = TimeSpan.FromMilliseconds(150);
        TimeSpan heartbeatInterval = TimeSpan.FromSeconds(10);

        using var streamCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        using var creditAvailable = new SemaphoreSlim(0, TelemetryStreamProtocol.DefaultMaxCredits * 4);

        var creditLock = new Lock();
        int availableCredits = TelemetryStreamProtocol.DefaultMaxCredits;
        bool backpressureReported = false;
        long sentEventSeq = Math.Max(0L, request.AfterSequence ?? 0L);
        long sentSignalSeq = 0L;
        long? sentProcessRev = request.AfterProcessRevision;
        var inFlightBatches = new ConcurrentQueue<(long SignalSeq, bool IsOsShutdownDyingGasp, KernelTelemetryCollector.DropCounterWatermark DropWatermark)>();

        void UpdateBackpressureLocked()
        {
            bool shouldReport = availableCredits <= TelemetryStreamProtocol.ReservedCriticalCredits;
            if (shouldReport != backpressureReported)
            {
                backpressureReported = shouldReport;
                _telemetryCollector.AdjustStreamBackpressureCount(shouldReport ? 1 : -1);
            }
        }

        _ = Interlocked.Increment(ref _activeTelemetryStreamCount);

        Task readerTask = Task.Run(async () =>
        {
            try
            {
                while (!streamCts.IsCancellationRequested)
                {
                    TelemetryStreamFrame? inbound = await TelemetryStreamProtocol
                        .ReadFrameAsync(stream, streamCts.Token)
                        .ConfigureAwait(false);
                    if (inbound is null)
                    {
                        break;
                    }

                    if (inbound.Kind == TelemetryStreamFrameKind.CreditAck && inbound.CreditAck is not null)
                    {
                        TelemetryStreamCreditAck ack = inbound.CreditAck;
                        long ackedSignalSeq = 0L;
                        bool ackedOsShutdownDyingGasp = false;
                        KernelTelemetryCollector.DropCounterWatermark? ackedDropWatermark = null;
                        if (inFlightBatches.TryDequeue(out (long SignalSeq, bool IsOsShutdownDyingGasp, KernelTelemetryCollector.DropCounterWatermark DropWatermark) dequeued))
                        {
                            ackedSignalSeq = dequeued.SignalSeq;
                            ackedOsShutdownDyingGasp = dequeued.IsOsShutdownDyingGasp;
                            ackedDropWatermark = dequeued.DropWatermark;
                        }

                        _telemetryCollector.AcknowledgeStreamEvents(ack.AckedSequence, ackedSignalSeq, ackedDropWatermark);
                        _telemetryCollector.ApplyStreamAckFlags(ack.KillSwitchActive);
                        if (ackedOsShutdownDyingGasp)
                        {
                            _ = _osShutdownStreamAckTcs.TrySetResult(true);
                        }

                        int grant = Math.Max(0, ack.GrantedCredits);
                        if (grant > 0)
                        {
                            int updatedCredits;
                            lock (creditLock)
                            {
                                availableCredits = Math.Min(TelemetryStreamProtocol.DefaultMaxCredits, availableCredits + grant);
                                updatedCredits = availableCredits;
                                UpdateBackpressureLocked();
                            }

                            try
                            {
                                _ = creditAvailable.Release();
                            }
                            catch (SemaphoreFullException)
                            {
                            }
                            catch (ObjectDisposedException)
                            {
                            }

                            if (updatedCredits > TelemetryStreamProtocol.ReservedCriticalCredits)
                            {
                                _telemetryCollector.SignalStreamWakeup();
                            }
                        }
                    }
                    else if (inbound.Kind == TelemetryStreamFrameKind.Control && inbound.Control is not null)
                    {
                        TelemetryStreamControlUpdate ctrl = inbound.Control;
                        _telemetryCollector.ApplyStreamControlUpdate(
                            ctrl.TelemetryEnabled,
                            ctrl.ApiHookingEnabled,
                            ctrl.KillSwitchActive);
                        _apiHookManager.SetEnabled(ctrl.ApiHookingEnabled);
                    }
                }
            }
            catch (OperationCanceledException) when (streamCts.IsCancellationRequested)
            {
            }
            catch (Exception ex) when (ex is IOException or SocketException or InvalidDataException or ObjectDisposedException)
            {
            }
            finally
            {
                try
                {
                    await streamCts.CancelAsync().ConfigureAwait(false);
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }, CancellationToken.None);

        try
        {
            long lastWriteTimestamp = Stopwatch.GetTimestamp();

            while (!streamCts.IsCancellationRequested)
            {
                int credits;
                lock (creditLock)
                {
                    credits = availableCredits;
                }

                if (credits <= 0)
                {
                    // Wait for host CreditAck while keeping heartbeat liveness.
                    bool gotCredit = await creditAvailable.WaitAsync(flushInterval, streamCts.Token).ConfigureAwait(false);
                    if (!gotCredit && Stopwatch.GetElapsedTime(lastWriteTimestamp) >= heartbeatInterval)
                    {
                        await TelemetryStreamProtocol.WriteFrameAsync(
                            stream,
                            new TelemetryStreamFrame(TelemetryStreamFrameKind.Heartbeat),
                            streamCts.Token).ConfigureAwait(false);
                        lastWriteTimestamp = Stopwatch.GetTimestamp();
                    }

                    continue;
                }

                // Always preserve ReservedCriticalCredits (1) exclusively for SecuritySignals / Process / DyingGasp frames.
                bool criticalOnly = credits <= TelemetryStreamProtocol.ReservedCriticalCredits;

                await _telemetryCollector
                    .WaitForStreamDataAsync(flushInterval, criticalOnly, streamCts.Token)
                    .ConfigureAwait(false);

                int[]? activeJobPids = _processLifecycle.GetActiveJobProcessIdsSnapshot();

                if (activeJobPids is { Length: > 0 })
                {
                    _telemetryCollector.ReconcileJobTrackedProcesses(activeJobPids);
                }

                // Re-read credits in case host granted more while waiting.
                lock (creditLock)
                {
                    credits = availableCredits;
                }

                if (credits <= 0)
                {
                    continue;
                }

                criticalOnly = credits <= TelemetryStreamProtocol.ReservedCriticalCredits;

                bool sentAnyFrame = false;

                if (_telemetryCollector.TryBuildStreamBatch(
                    sentEventSeq,
                    sentSignalSeq,
                    sentProcessRev,
                    criticalOnly,
                    _agentInstanceId,
                    StreamBatchEventCap,
                    out GuestTelemetryBatch? batch,
                    out TelemetryStreamBatchFlags flags,
                    out long nextEventSeq,
                    out long nextSignalSeq,
                    out long? nextProcRev,
                    out KernelTelemetryCollector.DropCounterWatermark nextDropWatermark)
                    && batch is not null)
                {
                    lock (creditLock)
                    {
                        availableCredits--;
                        UpdateBackpressureLocked();
                    }

                    bool isOsShutdownDyingGasp = (flags & TelemetryStreamBatchFlags.OsShutdownPending) != 0;
                    inFlightBatches.Enqueue((nextSignalSeq, isOsShutdownDyingGasp, nextDropWatermark));

                    TelemetryStreamFrameKind kind = (flags & TelemetryStreamBatchFlags.DyingGasp) != 0
                        ? TelemetryStreamFrameKind.DyingGasp
                        : TelemetryStreamFrameKind.Batch;

                    await TelemetryStreamProtocol.WriteFrameAsync(
                        stream,
                        new TelemetryStreamFrame(kind, flags, Batch: batch),
                        streamCts.Token).ConfigureAwait(false);

                    sentEventSeq = nextEventSeq;
                    sentSignalSeq = nextSignalSeq;
                    sentProcessRev = nextProcRev;
                    lastWriteTimestamp = Stopwatch.GetTimestamp();
                    sentAnyFrame = true;
                }

                // Stream chunked out-of-process memory capture artifacts (<= 256 KiB per frame,
                // interleaved max 4 chunks/turn so batches and critical signals are never starved).
                if (!criticalOnly)
                {
                    for (int chunkTurn = 0; chunkTurn < 4; chunkTurn++)
                    {
                        if (!_telemetryCollector.TryDequeueMemoryArtifactChunk(out TelemetryMemoryArtifactChunk? artifactChunk)
                            || artifactChunk is null)
                        {
                            break;
                        }

                        await TelemetryStreamProtocol.WriteFrameAsync(
                            stream,
                            new TelemetryStreamFrame(
                                TelemetryStreamFrameKind.MemoryArtifactChunk,
                                MemoryArtifactChunk: artifactChunk),
                            streamCts.Token).ConfigureAwait(false);
                        lastWriteTimestamp = Stopwatch.GetTimestamp();
                        sentAnyFrame = true;
                    }
                }

                if (!sentAnyFrame && Stopwatch.GetElapsedTime(lastWriteTimestamp) >= heartbeatInterval)
                {
                    await TelemetryStreamProtocol.WriteFrameAsync(
                        stream,
                        new TelemetryStreamFrame(TelemetryStreamFrameKind.Heartbeat),
                        streamCts.Token).ConfigureAwait(false);
                    lastWriteTimestamp = Stopwatch.GetTimestamp();
                }
            }
        }
        catch (OperationCanceledException) when (streamCts.IsCancellationRequested || cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
        }
        finally
        {
            _ = Interlocked.Decrement(ref _activeTelemetryStreamCount);

            lock (creditLock)
            {
                if (backpressureReported)
                {
                    backpressureReported = false;
                    _telemetryCollector.AdjustStreamBackpressureCount(-1);
                }
            }

            try
            {
                await streamCts.CancelAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
            }

            try
            {
                await readerTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }

            _telemetryCollector.RollbackUnackedDropWatermark();
        }
    }

    private GuestControlResponse HandleGetDiagnostics(string requestId)
    {
        (int activeProcesses, bool processTreeExited) = _processLifecycle.ReadProcessState();
        int interactiveSessionCount = _processLifecycle.InteractiveRailSessionCount;

        TimeSpan uptime = DateTimeOffset.UtcNow - _startedAtUtc;
        IReadOnlyList<string> pinnedStartup = [];
        IReadOnlyList<string> rollingTail = [];
        long evictedCount = 0;
        _diagnosticRingBuffer?.GetSplitSnapshot(out pinnedStartup, out rollingTail, out evictedCount);

        string railExecTail = GuestDiagnosticRingBuffer.ReadRailExecLogTail(
            GuestDiagnosticRingBuffer.DefaultRailExecTailBytes);

        var headerBuilder = new StringBuilder(4096);
        headerBuilder.AppendLine("Guest Runtime Diagnostics");
        headerBuilder.AppendLine("=========================");
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"CapturedAtUtc: {DateTimeOffset.UtcNow:O}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"GuestAgentVersion: {AgentVersion}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ProcessId: {Environment.ProcessId}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSVersion: {Environment.OSVersion}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"StartedAtUtc: {_startedAtUtc:O}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"UptimeSeconds: {uptime.TotalSeconds:F1}"));
        headerBuilder.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"DebugLoggingEnabled: {_diagnosticRingBuffer?.IsDebugEnabled ?? false}"));
        headerBuilder.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"TelemetryEnabled: {_telemetryCollector.IsTelemetryEnabled} (TrackShellChildren={_telemetryCollector.TrackInteractiveShellChildren})"));
        headerBuilder.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"Sessions: InteractiveRail={interactiveSessionCount}, ActiveProcesses={activeProcesses}, ProcessTreeExited={processTreeExited}, ActiveControlClients={_activeClients.Count}"));
        headerBuilder.AppendLine();
        headerBuilder.AppendLine("Guest Subsystem Snapshot");
        headerBuilder.AppendLine("------------------------");
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ETW: {_telemetryCollector.BuildDiagnosticSummary()}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"GPU-PV: {GuestGpuDriverService.BuildDiagnosticSummary()}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"Plan9: {_mountManager.BuildDiagnosticSummary()}"));
        headerBuilder.AppendLine();

        if (pinnedStartup.Count > 0)
        {
            headerBuilder.AppendLine(string.Create(
                CultureInfo.InvariantCulture,
                $"GuestAgent Startup Log (pinned {pinnedStartup.Count} entries)"));
            headerBuilder.AppendLine("----------------------------------------");
            for (int i = 0; i < pinnedStartup.Count; i++)
            {
                headerBuilder.AppendLine(pinnedStartup[i]);
            }

            headerBuilder.AppendLine();
        }

        string? railExecSection = null;
        if (!string.IsNullOrWhiteSpace(railExecTail))
        {
            var railSb = new StringBuilder(railExecTail.Length + 96);
            railSb.AppendLine();
            railSb.AppendLine("Session Launcher Log Tail");
            railSb.AppendLine("-------------------------");
            railSb.AppendLine(railExecTail);
            railExecSection = railSb.ToString();
        }

        string combined = AssembleBudgetedDiagnosticsPayload(
            headerBuilder.ToString(),
            rollingTail,
            evictedCount,
            railExecSection,
            MaxDiagnosticsPayloadBytes);

        return new GuestControlResponse(
            RequestId: requestId,
            Success: true,
            GuestAgentVersion: AgentVersion,
            DiagnosticsLog: combined);
    }

    private static string AssembleBudgetedDiagnosticsPayload(
        string headerAndPinnedSection,
        IReadOnlyList<string> rollingTail,
        long evictedCount,
        string? railExecSection,
        int maxUtf8Bytes)
    {
        const string TailHeaderPrefix = "GuestAgent Rolling Log Tail";
        const string TruncationMarker = "[... older rolling log entries omitted to fit 1 MB diagnostics payload cap ...]";

        int headerBytes = Encoding.UTF8.GetByteCount(headerAndPinnedSection);
        int railBytes = string.IsNullOrEmpty(railExecSection) ? 0 : Encoding.UTF8.GetByteCount(railExecSection);
        int overheadBytes = 256;

        // Always keep header + subsystem snapshot + pinned startup section intact; trim only oldest rolling entries.
        int remainingForTail = maxUtf8Bytes - headerBytes - railBytes - overheadBytes;
        if (remainingForTail <= 0)
        {
            string fallback = string.IsNullOrEmpty(railExecSection)
                ? headerAndPinnedSection
                : headerAndPinnedSection + railExecSection;
            return CapUtf8PayloadKeepHead(fallback, maxUtf8Bytes);
        }

        int startIdx = rollingTail.Count;
        int usedTailBytes = 0;
        int nlBytes = Encoding.UTF8.GetByteCount(Environment.NewLine);
        for (int i = rollingTail.Count - 1; i >= 0; i--)
        {
            int entryBytes = Encoding.UTF8.GetByteCount(rollingTail[i]) + nlBytes;
            if (usedTailBytes + entryBytes > remainingForTail)
            {
                break;
            }

            usedTailBytes += entryBytes;
            startIdx = i;
        }

        bool omittedRolling = startIdx > 0;
        var sb = new StringBuilder(Math.Min(maxUtf8Bytes, headerAndPinnedSection.Length + usedTailBytes + 512));
        sb.Append(headerAndPinnedSection);
        sb.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"{TailHeaderPrefix} ({rollingTail.Count - startIdx} of {rollingTail.Count} entries, evicted={evictedCount})"));
        sb.AppendLine("----------------------------------------");

        if (rollingTail.Count == 0)
        {
            sb.AppendLine("(no rolling entries)");
        }
        else
        {
            if (omittedRolling)
            {
                sb.AppendLine(TruncationMarker);
            }

            for (int i = startIdx; i < rollingTail.Count; i++)
            {
                sb.AppendLine(rollingTail[i]);
            }
        }

        if (!string.IsNullOrEmpty(railExecSection))
        {
            sb.Append(railExecSection);
        }

        return CapUtf8PayloadKeepHead(sb.ToString(), maxUtf8Bytes);
    }

    private static string CapUtf8PayloadKeepHead(string text, int maxUtf8Bytes)
    {
        if (string.IsNullOrEmpty(text) || Encoding.UTF8.GetByteCount(text) <= maxUtf8Bytes)
        {
            return text;
        }

        const string TruncationMarker = "\r\n[... truncated to fit 1 MB diagnostics payload cap ...]";
        byte[] fullBytes = Encoding.UTF8.GetBytes(text);
        int markerBytes = Encoding.UTF8.GetByteCount(TruncationMarker);
        int keepHeadBytes = Math.Max(0, maxUtf8Bytes - markerBytes);
        if (keepHeadBytes == 0)
        {
            return TruncationMarker.Trim();
        }

        int endOffset = keepHeadBytes;
        while (endOffset > 0 && (fullBytes[endOffset] & 0xC0) == 0x80)
        {
            endOffset--;
        }

        return Encoding.UTF8.GetString(fullBytes, 0, endOffset) + TruncationMarker;
    }

    private async Task<GuestControlResponse> HandleDumpProcessMemoryAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.ProcessId is not int processId || processId <= 0)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "A positive ProcessId is required for DumpProcessMemory.");
        }

        (string dumpPath, long totalBytes) = await Task.Run(
            () => CreateProcessMemoryDump(processId),
            cancellationToken).ConfigureAwait(false);

        if (_logger is not null)
        {
            GuestControlServerLog.MemoryDumpCreated(_logger, processId, dumpPath, totalBytes);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: dumpPath,
            TotalFileBytes: totalBytes);
    }

    private async Task<GuestControlResponse> HandleFlushVolumesAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        await _mountManager.FlushAllAsync(cancellationToken).ConfigureAwait(false);
        await Task.Run(FlushSystemVolumeAndRegistryBestEffort, cancellationToken).ConfigureAwait(false);

        if (_logger is not null)
        {
            GuestControlServerLog.VolumesFlushed(_logger);
        }

        return new GuestControlResponse(requestId, Success: true);
    }

    private async Task<GuestControlResponse> HandleConfigureVpnTunnelAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.VpnTunnelEnabled is not bool enabled)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "VpnTunnelEnabled is required for ConfigureVpnTunnel.");
        }

        if (enabled)
        {
            int mtu = request.VpnMtu is > 0 ? request.VpnMtu.Value : SandvisorConstants.GuestVpnMtu;
            await _vpnTunnelService
                .EnableAsync(mtu, request.VpnTunnelExecutablePath, request.VpnAdapterName, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            await _vpnTunnelService.DisableAsync(cancellationToken).ConfigureAwait(false);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            VpnTunnelActive: _vpnTunnelService.IsActive);
    }

    private async Task<GuestControlResponse> HandleUpgradeAgentAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.FilePath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "FilePath is required for UpgradeAgent.");
        }

        if (string.IsNullOrWhiteSpace(request.ExpectedSha256))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ExpectedSha256 is required for UpgradeAgent.");
        }

        string stagedPath = Path.GetFullPath(request.FilePath.Trim().Trim('"'));
        if (!File.Exists(stagedPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Staged upgrade binary not found: '{stagedPath}'.");
        }

        string serviceName = string.IsNullOrWhiteSpace(request.ServiceName)
            ? SandvisorConstants.GuestAgentServiceName
            : request.ServiceName.Trim();

        if (!IsValidServiceName(serviceName))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Invalid Windows service name '{serviceName}'.");
        }

        string? currentExePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExePath) || !File.Exists(currentExePath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Unable to resolve current GuestAgent executable path.");
        }

        string normalizedCurrentExe = Path.GetFullPath(currentExePath);
        string? currentAgentDirectory = _allowedUpgradeDirectory ?? Path.GetDirectoryName(normalizedCurrentExe);
        if (string.IsNullOrWhiteSpace(currentAgentDirectory)
            || !GuestProcessLifecycleCoordinator.IsDirectChildFileWithoutReparsePoint(stagedPath, currentAgentDirectory))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Staged upgrade binary must reside directly inside the GuestAgent directory without symbolic links.");
        }

        if (string.Equals(stagedPath, normalizedCurrentExe, StringComparison.OrdinalIgnoreCase))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Staged upgrade binary path cannot match the running executable path.");
        }

        // Lock down staged file ACL BEFORE hashing to eliminate the check-then-promote TOCTOU window.
        TryResetToInheritedAcl(stagedPath);

        string expectedHash = request.ExpectedSha256.Trim().Replace("-", string.Empty, StringComparison.Ordinal);
        string actualHash;
        await using (var lockedStagedStream = new FileStream(
            stagedPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 65536,
            FileOptions.Asynchronous | FileOptions.SequentialScan))
        {
            byte[] computedBytes = await SHA256.HashDataAsync(lockedStagedStream, cancellationToken)
                .ConfigureAwait(false);
            actualHash = Convert.ToHexStringLower(computedBytes);
        }

        if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Staged binary SHA-256 mismatch (expected '{expectedHash}', actual '{actualHash}').");
        }

        // Synchronously terminate any --gui-helper child so no open handle blocks binary replacement.
        await _guiBroker.BeginUpgradeShutdownAsync(cancellationToken).ConfigureAwait(false);

        string previousExePath = $"{normalizedCurrentExe}.prev";
        try
        {
            if (!GuestSystemNative.MoveFileExW(
                    normalizedCurrentExe,
                    previousExePath,
                    GuestSystemNative.MoveFileReplaceExisting))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"Failed to move current GuestAgent binary to '{previousExePath}' (Win32 error {error}).");
            }

            if (!GuestSystemNative.MoveFileExW(
                    stagedPath,
                    normalizedCurrentExe,
                    GuestSystemNative.MoveFileReplaceExisting))
            {
                int moveError = Marshal.GetLastPInvokeError();
                _ = GuestSystemNative.MoveFileExW(
                    previousExePath,
                    normalizedCurrentExe,
                    GuestSystemNative.MoveFileReplaceExisting);
                throw new Win32Exception(
                    moveError,
                    $"Failed to promote staged binary '{stagedPath}' to '{normalizedCurrentExe}' (Win32 error {moveError}).");
            }
        }
        catch
        {
            await _guiBroker.AbortUpgradeShutdownAsync().ConfigureAwait(false);
            throw;
        }

        TryResetToInheritedAcl(normalizedCurrentExe);

        if (_logger is not null)
        {
            GuestControlServerLog.UpgradeScheduled(_logger, normalizedCurrentExe, serviceName);
        }

        _ = Task.Run(
            async () =>
            {
                await Task.Delay(TimeSpan.FromMilliseconds(350), CancellationToken.None).ConfigureAwait(false);
                _scheduleServiceRestartAction(serviceName);
            },
            CancellationToken.None);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            GuestAgentVersion: AgentVersion,
            ResolvedGuestPath: normalizedCurrentExe,
            AgentSha256: AgentSha256);
    }

    private static (string DumpPath, long TotalBytes) CreateProcessMemoryDump(int processId)
    {
        _ = GuestTokenHelpers.TryEnablePrivilege(SeDebugPrivilegeName);

        SafeKernelHandle processHandle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryInformation
                | GuestSystemNative.ProcessVmRead
                | GuestSystemNative.ProcessDupHandle,
            inheritHandle: false,
            (uint)processId);

        if (processHandle.IsInvalid)
        {
            processHandle.Dispose();
            processHandle = GuestSystemNative.OpenProcess(
                GuestSystemNative.ProcessQueryInformation | GuestSystemNative.ProcessVmRead,
                inheritHandle: false,
                (uint)processId);
        }

        if (processHandle.IsInvalid)
        {
            int openError = Marshal.GetLastPInvokeError();
            processHandle.Dispose();
            throw new Win32Exception(
                openError,
                $"OpenProcess failed for PID {processId} with Win32 error {openError}.");
        }

        string dumpPath = Path.Combine(Path.GetTempPath(), $"proc-{processId}-{Guid.NewGuid():N}.dmp");
        bool dumpSucceeded = false;
        try
        {
            using (processHandle)
            using (var dumpFile = new FileStream(
                dumpPath,
                FileMode.CreateNew,
                FileAccess.ReadWrite,
                FileShare.None))
            {
                const int HResultBadLength = unchecked((int)0x80070018);
                const int HResultPartialCopy = unchecked((int)0x8007012B);
                const uint DumpFlags = GuestSystemNative.MiniDumpWithFullMemory
                    | GuestSystemNative.MiniDumpIgnoreInaccessibleMemory;

                int lastHresult = 0;
                bool wroteDump = false;
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    if (attempt > 0)
                    {
                        dumpFile.SetLength(0);
                        dumpFile.Position = 0;
                        Thread.Sleep(50 * attempt);
                    }

                    if (GuestSystemNative.MiniDumpWriteDump(
                            processHandle,
                            (uint)processId,
                            dumpFile.SafeFileHandle,
                            DumpFlags,
                            exceptionParam: nint.Zero,
                            userStreamParam: nint.Zero,
                            callbackParam: nint.Zero))
                    {
                        wroteDump = true;
                        break;
                    }

                    lastHresult = Marshal.GetLastPInvokeError();
                    if (lastHresult is not (HResultBadLength or HResultPartialCopy))
                    {
                        break;
                    }
                }

                if (!wroteDump)
                {
                    throw new IOException(
                        $"MiniDumpWriteDump failed for PID {processId} with error 0x{lastHresult:X8}.");
                }

                dumpFile.Flush(flushToDisk: true);
                dumpSucceeded = true;
            }

            long totalBytes = new FileInfo(dumpPath).Length;
            return (dumpPath, totalBytes);
        }
        finally
        {
            if (!dumpSucceeded)
            {
                GuestFileTransferHandler.TryDeleteFileBestEffort(dumpPath);
            }
        }
    }

    private static void FlushSystemVolumeAndRegistryBestEffort()
    {
        SafeKernelHandle volumeHandle = GuestSystemNative.CreateFileW(
            @"\\.\C:",
            GuestSystemNative.GenericWrite,
            GuestSystemNative.FileShareRead | GuestSystemNative.FileShareWrite,
            securityAttributes: nint.Zero,
            GuestSystemNative.OpenExisting,
            flagsAndAttributes: 0u,
            templateFile: nint.Zero);

        if (volumeHandle.IsInvalid)
        {
            volumeHandle.Dispose();
            volumeHandle = GuestSystemNative.CreateFileW(
                @"\\.\C:",
                GuestSystemNative.FileWriteData,
                GuestSystemNative.FileShareRead | GuestSystemNative.FileShareWrite,
                securityAttributes: nint.Zero,
                GuestSystemNative.OpenExisting,
                flagsAndAttributes: 0u,
                templateFile: nint.Zero);
        }

        using (volumeHandle)
        {
            if (!volumeHandle.IsInvalid)
            {
                _ = GuestSystemNative.FlushFileBuffers(volumeHandle);
            }
        }

        _ = GuestSystemNative.RegFlushKey(GuestSystemNative.s_hkeyLocalMachine);
        _ = GuestSystemNative.RegFlushKey(GuestSystemNative.s_hkeyUsers);
    }

    private static bool IsValidServiceName(string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName) || serviceName.Length > 256)
        {
            return false;
        }

        for (int i = 0; i < serviceName.Length; i++)
        {
            char ch = serviceName[i];
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('_' or '-' or '.'))
            {
                return false;
            }
        }

        return true;
    }

    private static unsafe void ScheduleDetachedServiceRestart(string serviceName)
    {
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string commandLine =
            $"\"{cmdPath}\" /c ping -n 2 127.0.0.1 >nul & sc stop \"{serviceName}\" >nul 2>&1 & for /L %i in (1,1,15) do @(ping -n 2 127.0.0.1 >nul & sc start \"{serviceName}\" >nul 2>&1 && exit /b 0)";

        char[] commandLineBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(commandLineBuffer);

        GuestSystemNative.StartupInfoW startupInfo = default;
        startupInfo.Cb = (uint)sizeof(GuestSystemNative.StartupInfoW);

        fixed (char* commandLinePtr = commandLineBuffer)
        {
            uint flags = GuestSystemNative.CreateNoWindow | GuestSystemNative.CreateBreakawayFromJob;
            if (!GuestSystemNative.CreateProcessW(
                    applicationName: null,
                    commandLine: commandLinePtr,
                    processAttributes: nint.Zero,
                    threadAttributes: nint.Zero,
                    inheritHandles: false,
                    creationFlags: flags,
                    environment: nint.Zero,
                    currentDirectory: Environment.SystemDirectory,
                    ref startupInfo,
                    out GuestSystemNative.ProcessInformation processInfo))
            {
                if (!GuestSystemNative.CreateProcessW(
                        applicationName: null,
                        commandLine: commandLinePtr,
                        processAttributes: nint.Zero,
                        threadAttributes: nint.Zero,
                        inheritHandles: false,
                        creationFlags: GuestSystemNative.CreateNoWindow,
                        environment: nint.Zero,
                        currentDirectory: Environment.SystemDirectory,
                        ref startupInfo,
                        out processInfo))
                {
                    return;
                }
            }

            using var processHandle = new SafeKernelHandle(processInfo.ProcessHandle, ownsHandle: true);
            using var threadHandle = new SafeKernelHandle(processInfo.ThreadHandle, ownsHandle: true);
        }
    }

    private async Task<GuestControlResponse> HandlePrepareGpuDriversAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        string detail = await GuestGpuDriverService
            .PrepareGpuDriversAsync(request.ExpectedGpuDriverHash, _logger, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            GpuStatusDetail: detail);
    }

    private GuestControlResponse HandleCleanupGpuDrivers(string requestId)
    {
        GuestGpuDriverService.CleanupDanglingHostDriverStoreMount();
        return new GuestControlResponse(RequestId: requestId, Success: true);
    }

    private async Task<GuestControlResponse> HandleVerifyGpuReadyAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        GuestGpuVerificationResult result = await GuestGpuDriverService
            .VerifyGpuReadyAsync(_logger, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: requestId,
            Success: true,
            GpuReady: result.Ready,
            GpuStatusDetail: result.Detail);
    }

    private async Task<GuestControlResponse> HandleShutdownGuestAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        Volatile.Write(ref _hostRequestedShutdown, 1);

        if (_logger is not null)
        {
            GuestControlServerLog.ShutdownRequested(_logger);
        }

        await _mountManager.FlushAllAsync(cancellationToken).ConfigureAwait(false);
        await _mountManager.UnmountAllAsync(cancellationToken).ConfigureAwait(false);
        await _shutdownAction(cancellationToken).ConfigureAwait(false);

        return new GuestControlResponse(requestId, Success: true);
    }

    private static unsafe Task InitiateWindowsShutdownAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        GuestTokenHelpers.EnablePrivilege(SeShutdownPrivilegeName);

        if (!GuestSystemNative.InitiateSystemShutdownExW(
                machineName: null,
                message: null,
                timeoutSeconds: 0,
                forceAppsClosed: true,
                rebootAfterShutdown: false,
                reason: ShutdownReasonPlannedApplication))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"InitiateSystemShutdownExW failed with Win32 error {error}.");
        }

        return Task.CompletedTask;
    }
}
