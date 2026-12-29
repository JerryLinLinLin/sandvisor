using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxRuntimeCoordinator
{
    private const int MaxSanitizedGuestCount = 100_000;
    private static readonly TimeSpan s_runtimeMetricsSampleTimeout = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan s_activeVhdxMetricsSizeCacheTtl = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_staticDiskMetricsSizeCacheTtl = TimeSpan.FromMinutes(10);

    public async Task<IpcResponse> HandleGetSandboxRuntimeMetricsAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
        bool isAdmin,
        Func<string?, TimeSpan, bool, long?> readCachedFileSize,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(readCachedFileSize);

        string trimmedId = sandboxId?.Trim() ?? string.Empty;
        if (trimmedId.Length == 0 || !ResourceIdValidator.IsValidId(trimmedId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "Invalid sandbox identifier.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (_runningSessions.TryGetValue(trimmedId, out ActiveSandboxSession? session))
        {
            if (!HostEnvironmentService.IsCallerAuthorizedForSession(caller, session, isAdmin))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            SandboxRuntimeMetrics liveMetrics = await session.GetOrSampleRuntimeMetricsAsync(
                () => SampleRunningSessionMetricsCoreAsync(session, readCachedFileSize),
                cancellationToken).ConfigureAwait(false);

            return new IpcResponse(
                requestId,
                Success: true,
                RuntimeMetrics: liveMetrics);
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        SandboxProfile? profile = null;
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            if (string.Equals(state.Sandboxes[i].Id, trimmedId, StringComparison.OrdinalIgnoreCase))
            {
                profile = state.Sandboxes[i];
                break;
            }
        }

        if (profile is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Sandbox '{trimmedId}' was not found.",
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (!HostEnvironmentService.IsCallerAuthorizedForResource(caller, profile.OwnerSid, isAdmin))
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        long activeVhdxBytes = Math.Max(
            0L,
            readCachedFileSize(profile.ActiveVhdxPath, s_staticDiskMetricsSizeCacheTtl, true)
                ?? profile.FileSizeBytes
                ?? 0L);

        long snapshotsBytes = ComputeSnapshotsTotalBytes(profile, readCachedFileSize);
        long savedStateBytes = !string.IsNullOrWhiteSpace(profile.SavedStateFilePath)
            ? Math.Max(
                0L,
                readCachedFileSize(profile.SavedStateFilePath, s_staticDiskMetricsSizeCacheTtl, true)
                    ?? profile.SavedStateFileSizeBytes
                    ?? 0L)
            : 0L;

        var staticMetrics = new SandboxRuntimeMetrics(
            SandboxId: profile.Id,
            IsRunning: false,
            SampledAtUtc: DateTimeOffset.UtcNow,
            StartedAtUtc: null,
            ProcessorCount: Math.Max(1, profile.Resources.ProcessorCount),
            MemoryLimitMb: Math.Max(512, profile.Resources.MemoryLimitMb),
            CpuPercent: null,
            MemoryUsedBytes: null,
            MemoryTotalBytes: null,
            ActiveProcessCount: 0,
            TotalOsProcessCount: null,
            ActiveWindowCount: 0,
            ActiveNetworkConnections: null,
            NetworkRxBytesPerSec: null,
            NetworkTxBytesPerSec: null,
            NetworkTotalRxBytes: null,
            NetworkTotalTxBytes: null,
            DiskReadBytesPerSec: null,
            DiskWriteBytesPerSec: null,
            ActiveVhdxBytes: activeVhdxBytes,
            SnapshotsTotalBytes: snapshotsBytes,
            SavedStateBytes: savedStateBytes,
            GuestDiskFreeBytes: null,
            GuestDiskTotalBytes: null,
            HasGuestMetrics: false,
            IsGuestMetricsSupported: true);

        return new IpcResponse(
            requestId,
            Success: true,
            RuntimeMetrics: staticMetrics);
    }

    private async Task<SandboxRuntimeMetrics> SampleRunningSessionMetricsCoreAsync(
        ActiveSandboxSession session,
        Func<string?, TimeSpan, bool, long?> readCachedFileSize)
    {
        // Never acquire _sandboxLocks or session.SessionLock here; snapshot safe fields once.
        SandboxInstanceState state = session.State;
        bool isRunningNow = state == SandboxInstanceState.Running
            && !session.IsExternalStopRequested
            && !session.IsOsShutdownGraceActive;
        GuestAgentHealth agentHealth = session.AgentHealth;
        Guid runtimeVmId = session.RuntimeVmId;
        NetworkIsolationMode networkMode = session.EffectiveNetwork.Mode;
        Guid endpointId = session.NetworkEndpoint?.EndpointId ?? Guid.Empty;
        HostVpnTunnelBridge? vpnBridge = session.VpnTunnelBridge;
        ResourceQuotaSettings resources = session.EffectiveResources;
        string? agentInstanceId = session.LastKnownAgentInstanceId;
        int activeProcessCount = session.ActiveProcessCount;
        int activeWindowCount = session.ActiveWindowCount;
        DateTimeOffset startedAtUtc = session.CurrentBootStartedAtUtc;
        string vhdxPath = session.VhdxPath;

        using var sampleCts = new CancellationTokenSource(s_runtimeMetricsSampleTimeout);
        CancellationToken sampleCt = sampleCts.Token;

        // 1. Host disk footprint (active differencing disk + snapshots, zero VHDX mount).
        long activeVhdxBytes = Math.Max(0L, readCachedFileSize(vhdxPath, s_activeVhdxMetricsSizeCacheTtl, false) ?? 0L);
        long snapshotsBytes = 0L;
        long savedStateBytes = 0L;
        if (session.LifecycleMode == LifecycleMode.Persistent && !sampleCt.IsCancellationRequested)
        {
            try
            {
                SandvisorStateDocument doc = await _configStore.GetStateAsync(sampleCt).ConfigureAwait(false);
                for (int i = 0; i < doc.Sandboxes.Count; i++)
                {
                    SandboxProfile candidate = doc.Sandboxes[i];
                    if (string.Equals(candidate.Id, session.SandboxId, StringComparison.OrdinalIgnoreCase))
                    {
                        snapshotsBytes = ComputeSnapshotsTotalBytes(candidate, readCachedFileSize);
                        if (!string.IsNullOrWhiteSpace(candidate.SavedStateFilePath))
                        {
                            savedStateBytes = Math.Max(
                                0L,
                                readCachedFileSize(candidate.SavedStateFilePath, s_staticDiskMetricsSizeCacheTtl, true)
                                    ?? candidate.SavedStateFileSizeBytes
                                    ?? 0L);
                        }

                        break;
                    }
                }
            }
            catch (OperationCanceledException) when (sampleCts.IsCancellationRequested)
            {
                // Degrade gracefully when state lookup exceeds the per-sample timeout budget.
            }
        }

        // 2. Host network counters (tamper-proof across all 5 isolation modes).
        bool hasNetCounters = false;
        ulong netRxTotal = 0UL;
        ulong netTxTotal = 0UL;

        if (networkMode == NetworkIsolationMode.AirGapped)
        {
            hasNetCounters = true;
        }
        else if (networkMode == NetworkIsolationMode.VpnTunnel)
        {
            if (vpnBridge is not null)
            {
                netRxTotal = (ulong)Math.Max(0L, vpnBridge.TotalBytesReceived);
                netTxTotal = (ulong)Math.Max(0L, vpnBridge.TotalBytesSent);
                hasNetCounters = true;
            }
        }
        else if (isRunningNow && endpointId != Guid.Empty && !sampleCt.IsCancellationRequested)
        {
            bool allowDetailedFallback = !session.IsHcnDetailedFallbackUnavailable;
            HcnEndpointTrafficStats? hcnStats = null;
            bool hcnTimedOut = false;
            try
            {
                hcnStats = await _hcnNetworkManager
                    .TryQueryEndpointTrafficStatsAsync(endpointId, allowDetailedFallback, sampleCt)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (sampleCts.IsCancellationRequested)
            {
                hcnTimedOut = true;
            }

            if (hcnStats is not null)
            {
                netRxTotal = hcnStats.BytesReceived;
                netTxTotal = hcnStats.BytesSent;
                hasNetCounters = true;
            }
            else if (allowDetailedFallback && !hcnTimedOut)
            {
                session.MarkHcnDetailedFallbackUnavailable();
            }
        }

        // 3. Guest metrics (single on-demand authenticated HvSocket RPC; skipped if unhealthy or unsupported).
        bool? cachedSupport = session.TryGetCachedSupportsRuntimeMetrics();
        bool isGuestMetricsSupported = cachedSupport != false;
        GuestRuntimeMetricsSnapshot? guestSnapshot = null;

        if (isRunningNow
            && agentHealth == GuestAgentHealth.Healthy
            && runtimeVmId != Guid.Empty
            && isGuestMetricsSupported
            && !sampleCt.IsCancellationRequested)
        {
            GuestRuntimeMetricsProbeResult probe;
            try
            {
                probe = await _guestControlClient
                    .GetRuntimeMetricsAsync(
                        runtimeVmId,
                        skipNetworkConnections: networkMode == NetworkIsolationMode.AirGapped,
                        sampleCt)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (sampleCts.IsCancellationRequested)
            {
                probe = default;
            }

            if (probe.UnsupportedCommand)
            {
                isGuestMetricsSupported = false;
                session.CacheSupportsRuntimeMetrics(agentInstanceId, supported: false);
            }
            else if (probe.Snapshot is not null)
            {
                guestSnapshot = probe.Snapshot;
                if (cachedSupport != true)
                {
                    session.CacheSupportsRuntimeMetrics(agentInstanceId, supported: true);
                }
            }
        }

        // 4. Sanitize untrusted guest inputs & compute monotonic deltas.
        ActiveSandboxSession.RuntimeMetricsDeltas deltas = session.ComputeAndUpdateRuntimeMetricsDeltas(
            agentInstanceId,
            guestSnapshot,
            networkMode,
            vpnBridge,
            hasNetCounters,
            netRxTotal,
            netTxTotal);

        ulong? sanitizedMemTotal = null;
        ulong? sanitizedMemUsed = null;
        int? sanitizedOsProcesses = null;
        int? sanitizedConnections = null;
        ulong? sanitizedGuestDiskTotal = null;
        ulong? sanitizedGuestDiskFree = null;

        if (guestSnapshot is not null)
        {
            ulong fallbackMemTotal = (ulong)Math.Max(512, resources.MemoryLimitMb) * 1024UL * 1024UL;
            ulong totalMem = guestSnapshot.MemoryTotalBytes > 0 ? guestSnapshot.MemoryTotalBytes : fallbackMemTotal;
            sanitizedMemTotal = totalMem;
            sanitizedMemUsed = Math.Min(guestSnapshot.MemoryUsedBytes, totalMem);

            sanitizedOsProcesses = Math.Clamp(guestSnapshot.TotalOsProcessCount, 0, MaxSanitizedGuestCount);
            sanitizedConnections = networkMode == NetworkIsolationMode.AirGapped
                ? 0
                : Math.Clamp(guestSnapshot.ActiveNetworkConnections, 0, MaxSanitizedGuestCount);

            if (guestSnapshot.GuestDiskTotalBytes > 0)
            {
                sanitizedGuestDiskTotal = guestSnapshot.GuestDiskTotalBytes;
                sanitizedGuestDiskFree = Math.Min(guestSnapshot.GuestDiskFreeBytes, guestSnapshot.GuestDiskTotalBytes);
            }
        }
        else if (networkMode == NetworkIsolationMode.AirGapped)
        {
            sanitizedConnections = 0;
        }

        return new SandboxRuntimeMetrics(
            SandboxId: session.SandboxId,
            IsRunning: isRunningNow,
            SampledAtUtc: DateTimeOffset.UtcNow,
            StartedAtUtc: startedAtUtc,
            ProcessorCount: Math.Max(1, resources.ProcessorCount),
            MemoryLimitMb: Math.Max(512, resources.MemoryLimitMb),
            CpuPercent: deltas.CpuPercent,
            MemoryUsedBytes: sanitizedMemUsed,
            MemoryTotalBytes: sanitizedMemTotal,
            ActiveProcessCount: Math.Max(0, activeProcessCount),
            TotalOsProcessCount: sanitizedOsProcesses,
            ActiveWindowCount: Math.Max(0, activeWindowCount),
            ActiveNetworkConnections: sanitizedConnections,
            NetworkRxBytesPerSec: deltas.NetworkRxBytesPerSec,
            NetworkTxBytesPerSec: deltas.NetworkTxBytesPerSec,
            NetworkTotalRxBytes: hasNetCounters ? netRxTotal : null,
            NetworkTotalTxBytes: hasNetCounters ? netTxTotal : null,
            DiskReadBytesPerSec: deltas.DiskReadBytesPerSec,
            DiskWriteBytesPerSec: deltas.DiskWriteBytesPerSec,
            ActiveVhdxBytes: activeVhdxBytes,
            SnapshotsTotalBytes: snapshotsBytes,
            SavedStateBytes: savedStateBytes,
            GuestDiskFreeBytes: sanitizedGuestDiskFree,
            GuestDiskTotalBytes: sanitizedGuestDiskTotal,
            HasGuestMetrics: guestSnapshot is not null,
            IsGuestMetricsSupported: isGuestMetricsSupported);
    }

    private static long ComputeSnapshotsTotalBytes(
        SandboxProfile profile,
        Func<string?, TimeSpan, bool, long?> readCachedFileSize)
    {
        long total = 0L;
        for (int i = 0; i < profile.Snapshots.Count; i++)
        {
            SnapshotRecord snap = profile.Snapshots[i];
            long size = readCachedFileSize(snap.FrozenVhdxPath, s_staticDiskMetricsSizeCacheTtl, true)
                ?? snap.FileSizeBytes
                ?? 0L;
            if (size > 0)
            {
                total += size;
            }
        }

        return total;
    }
}
