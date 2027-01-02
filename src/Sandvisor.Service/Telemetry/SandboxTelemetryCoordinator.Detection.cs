using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxTelemetryCoordinator
{
    private const int HostCoalesceDelayMs = 100;
    private const int PendingSliceFlushDelayMs = 5_000;
    private const int MaxCoalescedHostNetworkEvents = 2_048;
    private const int MaxCoalescedHostSecuritySignals = 512;
    private const int MaxProcessIconLookupPaths = 256;

    private sealed class PendingSliceFlushSlot : IDisposable
    {
        public Lock SyncRoot { get; } = new();

        public Timer? Timer;

        public bool Armed;

        public bool Disposed;

        public string? LastSandboxName;

        public string? LastOwnerSid;

        public void Dispose()
        {
            Timer? timer;
            lock (SyncRoot)
            {
                if (Disposed)
                {
                    return;
                }

                Disposed = true;
                Armed = false;
                timer = Timer;
                Timer = null;
            }

            timer?.Dispose();
        }
    }

    private sealed class HostFeedCoalescer : IDisposable
    {
        public Lock SyncRoot { get; } = new();

        public List<TelemetryNetworkEvent> PendingNetwork { get; } = [];

        public List<TelemetrySecuritySignal> PendingSignals { get; } = [];

        public string? LastSandboxName;

        public string? LastOwnerSid;

        public bool FlushScheduled;

        public bool Disposed;

        public Timer? Timer;

        public bool HasPending
        {
            get
            {
                lock (SyncRoot)
                {
                    return PendingNetwork.Count > 0 || PendingSignals.Count > 0;
                }
            }
        }

        public void Dispose()
        {
            Timer? timer;
            lock (SyncRoot)
            {
                if (Disposed)
                {
                    return;
                }

                Disposed = true;
                FlushScheduled = false;
                timer = Timer;
                Timer = null;
                PendingNetwork.Clear();
                PendingSignals.Clear();
            }

            timer?.Dispose();
        }
    }

    private sealed record StopDetectionFinalizationPlan(
        SandboxDetectionPipeline? Pipeline,
        AsyncDecisionDispatchPlan? FinalDecisionPlan,
        string SandboxName,
        string? OwnerSid,
        bool GenerateFinalReport,
        bool HasRemoteAnalysisModel);

    private readonly RulePackManager _rulePackManager;
    private readonly ModelVaultStore _modelVaultStore;
    private readonly ModelProtocolClients _modelProtocolClients;
    private readonly NeroReportEngine _neroReportEngine;
    private readonly ServiceHostProxyResolver? _hostProxyResolver;
    private readonly CancellationTokenSource _detectionCts = new();
    private readonly ConcurrentDictionary<string, Lock> _ingestLocks =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, SandboxDetectionPipeline> _pipelines =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, HostFeedCoalescer> _hostCoalescers =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, PendingSliceFlushSlot> _pendingSliceFlushTimers =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _stoppedReportGenerationInFlight =
        new(StringComparer.OrdinalIgnoreCase);

    internal RulePackManager RulePackManager => _rulePackManager;

    internal ModelVaultStore ModelVaultStore => _modelVaultStore;

    public IpcResponse HandleListRulePacks(string requestId, string? languageCode = null)
    {
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            RulePacks: _rulePackManager.ListRulePacks(languageCode));
    }

    public IpcResponse HandleGetRulePackPreview(
        string requestId,
        GetRulePackPreviewRequest? request)
    {
        return _rulePackManager.HandleGetRulePackPreview(requestId, request);
    }

    public void RecordHostHcnEgressBytes(
        string sandboxId,
        long incrementalBytes,
        long totalBytes)
    {
        if (string.IsNullOrWhiteSpace(sandboxId)
            || (incrementalBytes <= 0 && totalBytes <= 0)
            || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        lock (GetIngestLock(trimmedId))
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (!_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? running) || running is null)
            {
                return;
            }

            string sandboxName = running.Name;
            string? ownerSid = running.OwnerSid;

            SandboxDetectionPipeline pipeline = GetOrCreatePipeline(trimmedId, sandboxName, ownerSid);
            if (pipeline.IsFinalized)
            {
                return;
            }

            bool hasPending = pipeline.RecordHostHcnEgressBytes(incrementalBytes, totalBytes, DateTimeOffset.UtcNow);
            if (hasPending || pipeline.HasPendingSliceWork)
            {
                ArmPendingSliceFlushTimerIfNeeded(trimmedId, sandboxName, ownerSid, pipeline);
            }
        }
    }

    internal void SyncMappedHostPathPrefixes(
        string sandboxId,
        IReadOnlyList<string>? prefixes)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        lock (GetIngestLock(trimmedId))
        {
            if (_pipelines.TryGetValue(trimmedId, out SandboxDetectionPipeline? pipeline)
                && !pipeline.IsFinalized)
            {
                pipeline.SetMappedHostPathPrefixes(prefixes);
                List<string>? guestMountPrefixes = CollectRunningSessionPlan9GuestMountPoints(trimmedId);
                if (guestMountPrefixes is { Count: > 0 })
                {
                    pipeline.SyncPlan9SharePrefixes(guestMountPrefixes);
                }
            }
        }
    }

    internal void RecordStaticCapabilityProfile(
        string sandboxId,
        StaticCapabilityProfile profile,
        string? sandboxName = null,
        string? ownerSid = null)
    {
        if (string.IsNullOrWhiteSpace(sandboxId)
            || profile is null
            || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        lock (GetIngestLock(trimmedId))
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (_pipelines.TryGetValue(trimmedId, out SandboxDetectionPipeline? pipeline))
            {
                if (!pipeline.IsFinalized)
                {
                    pipeline.RecordStaticCapabilityProfile(profile);
                }

                return;
            }

            if (_runtime.IsRunning(trimmedId)
                || _preVerifiedLaunchSignatures.ContainsKey(trimmedId)
                || TryGetProcessTrustTable(trimmedId, out _))
            {
                GetOrCreateProcessTrustTable(trimmedId).RecordStaticCapabilityProfile(profile);
            }
        }
    }

    internal void RecordStaticCapabilityProfiles(
        string sandboxId,
        IReadOnlyList<StaticCapabilityProfile> profiles,
        string? sandboxName = null,
        string? ownerSid = null)
    {
        if (string.IsNullOrWhiteSpace(sandboxId)
            || profiles is null or { Count: 0 }
            || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        lock (GetIngestLock(trimmedId))
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (_pipelines.TryGetValue(trimmedId, out SandboxDetectionPipeline? pipeline))
            {
                if (pipeline.IsFinalized)
                {
                    return;
                }

                for (int i = 0; i < profiles.Count; i++)
                {
                    if (profiles[i] is not null)
                    {
                        pipeline.RecordStaticCapabilityProfile(profiles[i]);
                    }
                }

                return;
            }

            if (_runtime.IsRunning(trimmedId)
                || _preVerifiedLaunchSignatures.ContainsKey(trimmedId)
                || TryGetProcessTrustTable(trimmedId, out _))
            {
                ProcessTrustTable trustTable = GetOrCreateProcessTrustTable(trimmedId);
                for (int i = 0; i < profiles.Count; i++)
                {
                    if (profiles[i] is not null)
                    {
                        trustTable.RecordStaticCapabilityProfile(profiles[i]);
                    }
                }
            }
        }
    }

    internal Lock GetIngestLock(string sandboxId) =>
        _ingestLocks.GetOrAdd(sandboxId.Trim(), static _ => new Lock());

    internal SandboxDetectionPipeline GetOrCreatePipeline(
        string sandboxId,
        string? sandboxName = null,
        string? ownerSid = null)
    {
        string trimmedId = sandboxId.Trim();
        bool created = false;
        SandboxDetectionPipeline pipeline = _pipelines.GetOrAdd(
            trimmedId,
            id =>
            {
                created = true;
                return new SandboxDetectionPipeline(
                    id,
                    sandboxName ?? id,
                    ownerSid,
                    _rulePackManager,
                    _modelVaultStore,
                    _modelProtocolClients,
                    _neroReportEngine,
                    _logger,
                    processTrustTable: GetOrCreateProcessTrustTable(id),
                    authenticodeVerifier: _authenticodeVerifier,
                    hostProxyResolver: _hostProxyResolver);
            });

        pipeline.UpdateMetadata(sandboxName, ownerSid);
        if (_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession) && runningSession is not null)
        {
            IReadOnlyList<string> infraPrefixes = GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                runningSession.Template,
                runningSession.BaseImage,
                runningSession.HookStagingDirectory);
            if (infraPrefixes.Count > 0)
            {
                pipeline.SyncExcludedInfrastructurePrefixes(infraPrefixes);
            }
        }

        if (created)
        {
            List<string>? runningPrefixes = CollectRunningSessionMappedHostPathPrefixes(trimmedId);
            if (runningPrefixes is { Count: > 0 })
            {
                pipeline.SetMappedHostPathPrefixes(runningPrefixes);
            }

            List<string>? guestMountPrefixes = CollectRunningSessionPlan9GuestMountPoints(trimmedId);
            if (guestMountPrefixes is { Count: > 0 })
            {
                pipeline.SyncPlan9SharePrefixes(guestMountPrefixes);
            }
        }

        return pipeline;
    }

    private SandboxDetectionPipeline CreateTransientPipeline(
        string sandboxId,
        string? sandboxName = null,
        string? ownerSid = null,
        ProcessTrustTable? trustTableOverride = null)
    {
        string trimmedId = sandboxId.Trim();
        ProcessTrustTable? resolvedTrust = trustTableOverride
            ?? (TryGetProcessTrustTable(trimmedId, out ProcessTrustTable? existingTrust) ? existingTrust : null);
        return new SandboxDetectionPipeline(
            trimmedId,
            string.IsNullOrWhiteSpace(sandboxName) ? trimmedId : sandboxName.Trim(),
            ownerSid,
            _rulePackManager,
            _modelVaultStore,
            _modelProtocolClients,
            _neroReportEngine,
            _logger,
            processTrustTable: resolvedTrust,
            authenticodeVerifier: _authenticodeVerifier,
            hostProxyResolver: _hostProxyResolver);
    }

    /// <summary>
    /// Flushes any coalesced host telemetry and buffered detection pipeline state (dirty Asta start
    /// markers, pending findings, and current active-time slice) before <c>.vmrs</c> hibernation save
    /// without marking the session finalized or processes exited, then releases in-memory runtime timers.
    /// </summary>
    public void FlushDetectionStateForSaveState(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        FlushHostFeedSynchronously(trimmedId);

        lock (GetIngestLock(trimmedId))
        {
            if (_pipelines.TryGetValue(trimmedId, out SandboxDetectionPipeline? pipeline))
            {
                _ = TryExecuteWithDatabase(
                    trimmedId,
                    fallbackName: null,
                    createIfMissing: false,
                    preOpenGuard: null,
                    db =>
                    {
                        pipeline.EnsureHydrated(db);
                        DetectionBatchOutput flushOut = pipeline.EvaluateHostFeedBatch(null, null, forceFlush: true);
                        pipeline.PersistBatchOutput(db, flushOut);
                        return true;
                    },
                    out _);
            }
        }

        ClearDetectionRuntimeState(trimmedId);

        lock (GetIngestLock(trimmedId))
        {
            if (TryGetProcessTrustTable(trimmedId, out ProcessTrustTable? trustTable)
                && trustTable?.SerializeState() is { } trustState)
            {
                _ = TryExecuteWithDatabase(
                    trimmedId,
                    fallbackName: null,
                    createIfMissing: false,
                    preOpenGuard: null,
                    db =>
                    {
                        db.SaveProcessTrustState(trustState);
                        return true;
                    },
                    out _);
            }
        }
    }

    public void RecordForensicHold(string sandboxId, string? reason)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        string? sandboxName = null;
        string? ownerSid = null;
        if (_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? running) && running is not null)
        {
            sandboxName = running.Name;
            ownerSid = running.OwnerSid;
        }

        lock (GetIngestLock(trimmedId))
        {
            _ = TryExecuteWithDatabase(
                trimmedId,
                fallbackName: sandboxName,
                createIfMissing: true,
                preOpenGuard: null,
                db =>
                {
                    db.SetForensicHold(true, reason);
                    return true;
                },
                out _,
                ownerSid: ownerSid);
        }
    }

    /// <summary>
    /// Strictly invoked AFTER <c>RunPostExitForensicOfflineAuditBestEffortAsync</c> completes on a
    /// forensic-held sandbox: merges offline artifacts, feeds <c>disk.file</c> (with Shannon entropy)
    /// and <c>disk.registry</c> into <c>Asta</c>/<c>Julius</c>, locks <c>final_safety_score</c>, and
    /// persists the <see cref="DetectionReportKind.ForensicHoldFinal"/> report before teardown closes/copies the DB.
    /// </summary>
    public async Task CompleteForensicOfflineAuditAsync(
        string sandboxId,
        string sandboxName,
        string? ownerSid,
        OfflineDiffResult diff,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || diff is null || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        FlushHostFeedSynchronously(trimmedId);

        SandboxDetectionPipeline pipeline = GetOrCreatePipeline(trimmedId, sandboxName, ownerSid);
        DateTimeOffset scannedAtUtc = DateTimeOffset.UtcNow;
        AsyncDecisionDispatchPlan? finalDecisionPlan = null;

        lock (GetIngestLock(trimmedId))
        {
            _ = TryExecuteWithDatabase(
                trimmedId,
                fallbackName: sandboxName,
                createIfMissing: true,
                preOpenGuard: null,
                db =>
                {
                    db.MergeOfflineArtifacts(sandboxName, diff, scannedAtUtc, ownerSid);
                    pipeline.EnsureHydrated(db);
                    RecordOfflineStaticProfiles(pipeline, diff);
                    DetectionBatchOutput output = pipeline.EvaluateOfflineDiff(
                        diff,
                        scannedAtUtc,
                        isFinalEvaluation: true);
                    pipeline.PersistBatchOutput(db, output);
                    if (output.AsyncDecisionPlan is not null
                        && pipeline.TryReserveDecisionDispatch(output.AsyncDecisionPlan, out JuliusStateSnapshot? dispatchState))
                    {
                        db.SaveDetectionSessionState(dispatchState!);
                        finalDecisionPlan = output.AsyncDecisionPlan;
                    }

                    return true;
                },
                out _,
                ownerSid: ownerSid);
        }

        if (finalDecisionPlan is not null)
        {
            await ExecuteReservedFinalDecisionAndBackfillAsync(
                trimmedId,
                sandboxName,
                ownerSid,
                pipeline,
                finalDecisionPlan,
                cancellationToken).ConfigureAwait(false);
        }

        await TryGenerateLifecycleReportBestEffortAsync(
            trimmedId,
            sandboxName,
            ownerSid,
            DetectionReportKind.ForensicHoldFinal,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Finalizes a forensic-held sandbox when offline VHDX diffing could not run (e.g., non-elevated
    /// test harness or missing VHDX), ensuring final safety score and forensic report are persisted.
    /// </summary>
    public async Task FinalizeForensicHoldWithoutOfflineAuditAsync(
        string sandboxId,
        string sandboxName,
        string? ownerSid,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        FlushHostFeedSynchronously(trimmedId);

        SandboxDetectionPipeline pipeline = GetOrCreatePipeline(trimmedId, sandboxName, ownerSid);
        AsyncDecisionDispatchPlan? finalDecisionPlan = null;
        lock (GetIngestLock(trimmedId))
        {
            _ = TryExecuteWithDatabase(
                trimmedId,
                fallbackName: sandboxName,
                createIfMissing: false,
                preOpenGuard: null,
                db =>
                {
                    pipeline.EnsureHydrated(db);
                    DetectionBatchOutput output = pipeline.FinalizeSessionEvaluation(DateTimeOffset.UtcNow);
                    pipeline.PersistBatchOutput(db, output);
                    if (output.AsyncDecisionPlan is not null
                        && pipeline.TryReserveDecisionDispatch(output.AsyncDecisionPlan, out JuliusStateSnapshot? dispatchState))
                    {
                        db.SaveDetectionSessionState(dispatchState!);
                        finalDecisionPlan = output.AsyncDecisionPlan;
                    }

                    return true;
                },
                out _,
                ownerSid: ownerSid);
        }

        if (finalDecisionPlan is not null)
        {
            await ExecuteReservedFinalDecisionAndBackfillAsync(
                trimmedId,
                sandboxName,
                ownerSid,
                pipeline,
                finalDecisionPlan,
                cancellationToken).ConfigureAwait(false);
        }

        await TryGenerateLifecycleReportBestEffortAsync(
            trimmedId,
            sandboxName,
            ownerSid,
            DetectionReportKind.ForensicHoldFinal,
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<IpcResponse> HandleGetProcessIconsAsync(
        string requestId,
        GetProcessIconsRequest? iconRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (iconRequest is null || string.IsNullOrWhiteSpace(iconRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedId = iconRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        (bool authorized, bool exists, string? knownName, string? ownerSid, _) =
            await ResolveSandboxAccessAsync(trimmedId, caller, cancellationToken).ConfigureAwait(false);
        if (!authorized)
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        if (!exists)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        IReadOnlyList<string> rawPaths = iconRequest.ImagePaths ?? [];
        var boundedPaths = new List<string>(Math.Min(rawPaths.Count, MaxProcessIconLookupPaths));
        for (int i = 0; i < rawPaths.Count && boundedPaths.Count < MaxProcessIconLookupPaths; i++)
        {
            if (!string.IsNullOrWhiteSpace(rawPaths[i]))
            {
                boundedPaths.Add(rawPaths[i].Trim());
            }
        }

        Dictionary<string, string> icons = TryExecuteWithDatabase(
            trimmedId,
            knownName,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.GetProcessIcons(boundedPaths),
            out Dictionary<string, string> loaded,
            ownerSid: ownerSid,
            requireWrite: false)
            ? loaded
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            ProcessIcons: new GetProcessIconsResponse(trimmedId, icons));
    }

    public async Task<IpcResponse> HandleQuerySandboxTimelineAsync(
        string requestId,
        SandboxTimelineRequest? timelineRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (timelineRequest is null || string.IsNullOrWhiteSpace(timelineRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedId = timelineRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        (bool authorized, bool exists, string? knownName, string? ownerSid, ActiveSandboxSession? runningSession) =
            await ResolveSandboxAccessAsync(trimmedId, caller, cancellationToken).ConfigureAwait(false);
        if (!authorized)
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        if (!exists)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (runningSession is not null
            && runningSession.IsTelemetryEnabled
            && !_activeStreamSandboxIds.ContainsKey(trimmedId))
        {
            await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
        }

        FlushHostFeedIfPending(trimmedId);

        bool hasDb = TryExecuteWithDatabase(
            trimmedId,
            knownName,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.QueryTimeline(timelineRequest),
            out SandboxTimelineResponse timeline,
            ownerSid: ownerSid,
            requireWrite: false);

        if (!hasDb)
        {
            int pageSize = Math.Clamp(timelineRequest.PageSize <= 0 ? 500 : timelineRequest.PageSize, 1, 1_000);
            timeline = new SandboxTimelineResponse(
                SandboxId: trimmedId,
                Page: 1,
                PageSize: pageSize,
                TotalCount: 0,
                TotalPages: 1,
                LastSequence: 0,
                SessionStartUtc: null,
                SessionEndUtc: null,
                ProcessSpans: [],
                DensityBuckets: [],
                Events: []);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            SandboxTimeline: timeline);
    }

    public async Task<IpcResponse> HandleGetDetectionAnalysisAsync(
        string requestId,
        DetectionAnalysisRequest? analysisRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (analysisRequest is null || string.IsNullOrWhiteSpace(analysisRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedId = analysisRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        (bool authorized, bool exists, string? knownName, string? ownerSid, ActiveSandboxSession? runningSession) =
            await ResolveSandboxAccessAsync(trimmedId, caller, cancellationToken).ConfigureAwait(false);
        if (!authorized)
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        if (!exists)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (runningSession is not null
            && runningSession.IsTelemetryEnabled
            && !_activeStreamSandboxIds.ContainsKey(trimmedId))
        {
            await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
        }

        FlushHostFeedIfPending(trimmedId);

        (ModelProfileSummaryDto? activeModel, _) = _modelVaultStore.GetActiveDecisionMetadata(ownerSid);
        string activeDecisionModelName = activeModel?.DisplayName ?? "Offline Baseline";
        bool isUsingOfflineBaseline = activeModel is null;

        bool hasDb = TryExecuteWithDatabase(
            trimmedId,
            knownName,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.GetDetectionAnalysis(
                analysisRequest,
                activeDecisionModelName,
                isUsingOfflineBaseline,
                JuliusScoringEngine.DefaultDecisionCallBudget,
                ResolveCustomRuleById),
            out DetectionAnalysisResponse analysis,
            ownerSid: ownerSid,
            requireWrite: false);

        if (!hasDb)
        {
            analysis = BuildEmptyDetectionAnalysisResponse(
                trimmedId,
                analysisRequest.BootSeq ?? 1,
                activeDecisionModelName,
                isUsingOfflineBaseline);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            DetectionAnalysis: analysis);
    }

    public async Task<IpcResponse> HandleGetDetectionReportAsync(
        string requestId,
        DetectionReportRequest? reportRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (reportRequest is null || string.IsNullOrWhiteSpace(reportRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedId = reportRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        (bool authorized, bool exists, string? knownName, string? ownerSid, ActiveSandboxSession? runningSession) =
            await ResolveSandboxAccessAsync(trimmedId, caller, cancellationToken).ConfigureAwait(false);
        if (!authorized)
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        if (!exists)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        bool isRunning = runningSession is not null;
        _pipelines.TryGetValue(trimmedId, out SandboxDetectionPipeline? pipeline);
        int cooldown = isRunning && pipeline is not null ? pipeline.GetInterimCooldownRemainingSeconds() : 0;
        bool inProgress = (pipeline?.IsReportGenerationInProgress ?? false)
            || _stoppedReportGenerationInFlight.ContainsKey(trimmedId);

        bool hasDb = TryExecuteWithDatabase(
            trimmedId,
            knownName,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.GetDetectionReport(
                reportRequest,
                canGenerateInterim: isRunning,
                cooldownRemainingSeconds: cooldown,
                isGenerationInProgress: inProgress),
            out DetectionReportResponse reportResponse,
            ownerSid: ownerSid,
            requireWrite: false);

        if (!hasDb)
        {
            reportResponse = new DetectionReportResponse(
                SandboxId: trimmedId,
                ReportRevision: 0,
                HasReport: false,
                CanGenerateInterim: isRunning,
                CooldownRemainingSeconds: cooldown,
                IsGenerationInProgress: inProgress,
                LatestReport: null,
                History: []);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            DetectionReport: reportResponse);
    }

    public async Task<IpcResponse> HandleGenerateReportAsync(
        string requestId,
        DetectionReportRequest? reportRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (reportRequest is null || string.IsNullOrWhiteSpace(reportRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedId = reportRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        (bool authorized, bool exists, string? knownName, string? ownerSid, ActiveSandboxSession? runningSession) =
            await ResolveSandboxAccessAsync(trimmedId, caller, cancellationToken).ConfigureAwait(false);
        if (!authorized)
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        if (!exists)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        bool isRunning = runningSession is not null;
        if (isRunning
            && runningSession!.IsTelemetryEnabled
            && !_activeStreamSandboxIds.ContainsKey(trimmedId))
        {
            await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
        }

        FlushHostFeedIfPending(trimmedId);

        SandboxDetectionPipeline pipeline = isRunning
            ? GetOrCreatePipeline(trimmedId, knownName ?? trimmedId, ownerSid)
            : (_pipelines.TryGetValue(trimmedId, out SandboxDetectionPipeline? cachedStopped)
                ? cachedStopped
                : CreateTransientPipeline(trimmedId, knownName ?? trimmedId, ownerSid));

        // Flush any buffered slice so the generated report reflects the latest observed behavior.
        if (isRunning)
        {
            lock (GetIngestLock(trimmedId))
            {
                _ = TryExecuteWithDatabase(
                    trimmedId,
                    knownName,
                    createIfMissing: false,
                    preOpenGuard: null,
                    db =>
                    {
                        pipeline.EnsureHydrated(db);
                        DetectionBatchOutput flushOut = pipeline.EvaluateHostFeedBatch(null, null, forceFlush: true);
                        pipeline.PersistBatchOutput(db, flushOut);
                        return true;
                    },
                    out _,
                    ownerSid: ownerSid);
            }
        }

        // Open database handle strictly for report generation; if no DB exists yet, cannot generate report.
        bool isForensicHold = false;
        string? dbSandboxName = null;
        bool hasDb = TryExecuteWithDatabase(
            trimmedId,
            knownName,
            createIfMissing: false,
            preOpenGuard: null,
            db =>
            {
                isForensicHold = db.IsForensicHoldActive;
                dbSandboxName = db.SandboxName;
                return true;
            },
            out _,
            ownerSid: ownerSid);

        if (!hasDb)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "No telemetry data has been recorded for this sandbox yet.",
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        string effectiveSandboxName = !string.IsNullOrWhiteSpace(knownName)
            ? knownName
            : (!string.IsNullOrWhiteSpace(dbSandboxName) ? dbSandboxName : trimmedId);
        pipeline.UpdateMetadata(effectiveSandboxName, ownerSid);

        DetectionReportKind kind = isRunning
            ? DetectionReportKind.InterimSnapshot
            : (isForensicHold ? DetectionReportKind.ForensicHoldFinal : DetectionReportKind.Final);

        bool trackStoppedInFlight = !isRunning;
        if (trackStoppedInFlight && !_stoppedReportGenerationInFlight.TryAdd(trimmedId, 0))
        {
            _ = TryExecuteWithDatabase(
                trimmedId,
                effectiveSandboxName,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.GetDetectionReport(reportRequest, isRunning, 0, isGenerationInProgress: true),
                out DetectionReportResponse busyState,
                ownerSid: ownerSid);

            return new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: "Report generation is already in progress for this sandbox.",
                ErrorCode: IpcErrorCodes.Conflict,
                DetectionReport: busyState);
        }

        (bool accepted, string? errorCode, string? errorMessage, DetectionReportDto? generatedReport) reportResult;
        try
        {
            // Execute report generation (which may perform up to 90s remote LLM HTTP I/O) outside SQLite locks.
            reportResult = await GenerateReportWithDatabaseAsync(
                trimmedId,
                effectiveSandboxName,
                ownerSid,
                pipeline,
                kind,
                reportRequest.BootSeq,
                reportRequest.LanguageCode,
                modelProfileIdOverride: reportRequest.ModelProfileId,
                enforceInterimCooldown: isRunning,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (trackStoppedInFlight)
            {
                _stoppedReportGenerationInFlight.TryRemove(trimmedId, out _);
            }
        }

        (bool accepted, string? errorCode, string? errorMessage, DetectionReportDto? generatedReport) = reportResult;

        if (!accepted)
        {
            int cooldown = isRunning ? pipeline.GetInterimCooldownRemainingSeconds() : 0;
            bool inProgress = pipeline.IsReportGenerationInProgress;
            _ = TryExecuteWithDatabase(
                trimmedId,
                knownName,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.GetDetectionReport(reportRequest, isRunning, cooldown, inProgress),
                out DetectionReportResponse currentState,
                ownerSid: ownerSid);

            return new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: errorMessage ?? "Report generation could not be started.",
                ErrorCode: errorCode ?? IpcErrorCodes.Conflict,
                DetectionReport: currentState);
        }

        DetectionReportResponse? finalResponse = null;
        _ = TryExecuteWithDatabase(
            trimmedId,
            knownName,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.GetDetectionReport(
                new DetectionReportRequest(trimmedId, reportRequest.BootSeq, generatedReport?.ReportId),
                canGenerateInterim: isRunning,
                cooldownRemainingSeconds: isRunning ? pipeline.GetInterimCooldownRemainingSeconds() : 0,
                isGenerationInProgress: false),
            out finalResponse,
            ownerSid: ownerSid);

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            DetectionReport: finalResponse);
    }

    internal void IngestGuestBatchWithDetectionLocked(
        SandboxTelemetryDatabase db,
        string sandboxId,
        string sandboxName,
        GuestTelemetryBatch batch,
        Guid? runtimeVmId,
        long maxStorageBytes,
        string? ownerSid,
        bool isResumingSavedState)
    {
        if (runtimeVmId.HasValue && runtimeVmId.Value != Guid.Empty)
        {
            _ = db.PreparePollCursor(
                sandboxName,
                runtimeVmId.Value,
                batch.AgentInstanceId,
                ownerSid,
                isResumingSavedState);
        }

        SandboxDetectionPipeline pipeline = GetOrCreatePipeline(sandboxId, sandboxName, ownerSid ?? db.OwnerSid);
        pipeline.EnsureHydrated(db);

        // This batch changes the table, so a stored copy is outdated from here on. Without one, a resume after a
        // service restart starts with no trust at all, which is safer than trust that misses the latest evidence.
        string? savedTrustState = db.TakeProcessTrustState();
        ProcessTrustTable trustTable = GetOrCreateProcessTrustTable(sandboxId);
        if (!trustTable.IsFollowing(db.CurrentBootSeq))
        {
            trustTable.StartFollowing(db.CurrentBootSeq, isResumingSavedState, savedTrustState);
        }

        trustTable.RecordAgentInstance(batch.AgentInstanceId);

        // Run Asta + Julius in memory BEFORE SQLite write transaction.
        DetectionBatchOutput detectionOutput = pipeline.EvaluateGuestBatch(batch);

        // Commit raw telemetry batch and detection artifacts sequentially inside per-sandbox ingest lock.
        db.MergeGuestBatch(
            sandboxName,
            batch,
            runtimeVmId,
            maxStorageBytes,
            ownerSid,
            isResumingSavedState);
        pipeline.PersistBatchOutput(db, detectionOutput);

        AsyncDecisionDispatchPlan? reservedPlan = null;
        if (detectionOutput.AsyncDecisionPlan is not null
            && pipeline.TryReserveDecisionDispatch(detectionOutput.AsyncDecisionPlan, out JuliusStateSnapshot? dispatchState))
        {
            try
            {
                db.SaveDetectionSessionState(dispatchState!);
                reservedPlan = detectionOutput.AsyncDecisionPlan;
            }
            catch
            {
                pipeline.ReleaseReservedDecisionDispatchSlot();
                throw;
            }
        }

        if (reservedPlan is not null)
        {
            LaunchReservedAsyncDecisionBackfill(sandboxId, sandboxName, ownerSid ?? db.OwnerSid, pipeline, reservedPlan);
        }

        if (pipeline.HasPendingSliceWork)
        {
            ArmPendingSliceFlushTimerIfNeeded(sandboxId, sandboxName, ownerSid ?? db.OwnerSid, pipeline);
        }
        else
        {
            DisarmPendingSliceFlushTimer(sandboxId);
        }
    }

    private void EnqueueCoalescedHostNetworkEvent(
        string sandboxId,
        string? sandboxName,
        string? ownerSid,
        TelemetryNetworkEvent hostEvent)
    {
        HostFeedCoalescer coalescer = _hostCoalescers.GetOrAdd(sandboxId, static _ => new HostFeedCoalescer());
        bool shouldStartTimer = false;

        lock (coalescer.SyncRoot)
        {
            if (coalescer.Disposed)
            {
                return;
            }

            if (!string.IsNullOrWhiteSpace(sandboxName))
            {
                coalescer.LastSandboxName = sandboxName;
            }

            if (!string.IsNullOrWhiteSpace(ownerSid))
            {
                coalescer.LastOwnerSid = ownerSid;
            }

            if (coalescer.PendingNetwork.Count < MaxCoalescedHostNetworkEvents)
            {
                coalescer.PendingNetwork.Add(hostEvent);
            }

            if (!coalescer.FlushScheduled)
            {
                coalescer.FlushScheduled = true;
                shouldStartTimer = true;
                coalescer.Timer ??= new Timer(
                    static state =>
                    {
                        (SandboxTelemetryCoordinator coord, string id) = ((SandboxTelemetryCoordinator, string))state!;
                        coord.RunTimerWork(id, coord.FlushHostFeedSynchronously);
                    },
                    (this, sandboxId),
                    Timeout.Infinite,
                    Timeout.Infinite);
            }
        }

        if (shouldStartTimer)
        {
            try
            {
                coalescer.Timer?.Change(HostCoalesceDelayMs, Timeout.Infinite);
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private void EnqueueCoalescedHostSecuritySignal(
        string sandboxId,
        string? sandboxName,
        string? ownerSid,
        TelemetrySecuritySignal hostSignal)
    {
        HostFeedCoalescer coalescer = _hostCoalescers.GetOrAdd(sandboxId, static _ => new HostFeedCoalescer());
        bool immediateFlush = hostSignal.Severity >= TelemetrySignalSeverity.Critical;
        bool shouldStartTimer = false;

        lock (coalescer.SyncRoot)
        {
            if (coalescer.Disposed)
            {
                return;
            }

            if (!string.IsNullOrWhiteSpace(sandboxName))
            {
                coalescer.LastSandboxName = sandboxName;
            }

            if (!string.IsNullOrWhiteSpace(ownerSid))
            {
                coalescer.LastOwnerSid = ownerSid;
            }

            if (coalescer.PendingSignals.Count < MaxCoalescedHostSecuritySignals)
            {
                coalescer.PendingSignals.Add(hostSignal);
            }

            if (immediateFlush)
            {
                coalescer.FlushScheduled = false;
                try
                {
                    coalescer.Timer?.Change(Timeout.Infinite, Timeout.Infinite);
                }
                catch (ObjectDisposedException)
                {
                }
            }
            else if (!coalescer.FlushScheduled)
            {
                coalescer.FlushScheduled = true;
                shouldStartTimer = true;
                coalescer.Timer ??= new Timer(
                    static state =>
                    {
                        (SandboxTelemetryCoordinator coord, string id) = ((SandboxTelemetryCoordinator, string))state!;
                        coord.RunTimerWork(id, coord.FlushHostFeedSynchronously);
                    },
                    (this, sandboxId),
                    Timeout.Infinite,
                    Timeout.Infinite);
            }
        }

        if (immediateFlush)
        {
            FlushHostFeedSynchronously(sandboxId);
        }
        else if (shouldStartTimer)
        {
            try
            {
                coalescer.Timer?.Change(HostCoalesceDelayMs, Timeout.Infinite);
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    /// <summary>
    /// Runs the work of a timer. An error has no caller to go to there, and would end the service with every sandbox.
    /// </summary>
    private void RunTimerWork(string sandboxId, Action<string> work)
    {
        try
        {
            work(sandboxId);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // The timers run several times a second, and a full disk or a locked database fails every time.
            long now = Environment.TickCount64;
            long nextWarning = Interlocked.Read(ref _nextTimerWarningTickCount);
            bool isWarningDue = now >= nextWarning
                && Interlocked.CompareExchange(
                    ref _nextTimerWarningTickCount,
                    now + (long)s_timerWarningInterval.TotalMilliseconds,
                    nextWarning) == nextWarning;
            LogTelemetryTimerFailed(_logger, isWarningDue ? LogLevel.Warning : LogLevel.Debug, sandboxId, ex);
        }
    }

    private void FlushHostFeedIfPending(string sandboxId)
    {
        if (_hostCoalescers.TryGetValue(sandboxId, out HostFeedCoalescer? coalescer) && coalescer.HasPending)
        {
            FlushHostFeedSynchronously(sandboxId);
        }
    }

    private void FlushHostFeedSynchronously(string sandboxId)
    {
        if (Volatile.Read(ref _disposed) != 0
            || !_hostCoalescers.TryGetValue(sandboxId, out HostFeedCoalescer? coalescer))
        {
            return;
        }

        List<TelemetryNetworkEvent>? networkBatch = null;
        List<TelemetrySecuritySignal>? signalBatch = null;
        string? sandboxName;
        string? ownerSid;

        lock (coalescer.SyncRoot)
        {
            coalescer.FlushScheduled = false;
            if (coalescer.PendingNetwork.Count == 0 && coalescer.PendingSignals.Count == 0)
            {
                return;
            }

            if (coalescer.PendingNetwork.Count > 0)
            {
                networkBatch = [.. coalescer.PendingNetwork];
                coalescer.PendingNetwork.Clear();
            }

            if (coalescer.PendingSignals.Count > 0)
            {
                signalBatch = [.. coalescer.PendingSignals];
                coalescer.PendingSignals.Clear();
            }

            sandboxName = coalescer.LastSandboxName;
            ownerSid = coalescer.LastOwnerSid;
        }

        if (!HasSufficientTelemetryDiskSpace())
        {
            return;
        }

        lock (GetIngestLock(sandboxId))
        {
            if (Volatile.Read(ref _disposed) != 0
                || !_hostCoalescers.TryGetValue(sandboxId, out HostFeedCoalescer? currentCoalescer)
                || !ReferenceEquals(currentCoalescer, coalescer))
            {
                return;
            }

            SandboxDetectionPipeline pipeline = GetOrCreatePipeline(sandboxId, sandboxName, ownerSid);
            long maxStorageBytes = Volatile.Read(ref _maxStorageBytes);
            AsyncDecisionDispatchPlan? reservedPlan = null;

            bool persisted = TryExecuteWithDatabase(
                sandboxId,
                fallbackName: sandboxName,
                createIfMissing: true,
                preOpenGuard: null,
                db =>
                {
                    pipeline.EnsureHydrated(db);

                    // Evaluate Asta + Julius in memory BEFORE SQLite write transaction.
                    DetectionBatchOutput detectionOutput = pipeline.EvaluateHostFeedBatch(
                        networkBatch,
                        signalBatch,
                        forceFlush: signalBatch is { Count: > 0 });

                    if (networkBatch is not null)
                    {
                        for (int i = 0; i < networkBatch.Count; i++)
                        {
                            db.InsertHostNetworkEvent(networkBatch[i], maxStorageBytes);
                        }
                    }

                    if (signalBatch is not null)
                    {
                        for (int i = 0; i < signalBatch.Count; i++)
                        {
                            db.InsertHostSecuritySignal(signalBatch[i]);
                        }
                    }

                    pipeline.PersistBatchOutput(db, detectionOutput);
                    if (detectionOutput.AsyncDecisionPlan is not null
                        && pipeline.TryReserveDecisionDispatch(detectionOutput.AsyncDecisionPlan, out JuliusStateSnapshot? dispatchState))
                    {
                        try
                        {
                            db.SaveDetectionSessionState(dispatchState!);
                            reservedPlan = detectionOutput.AsyncDecisionPlan;
                        }
                        catch
                        {
                            pipeline.ReleaseReservedDecisionDispatchSlot();
                            throw;
                        }
                    }

                    return true;
                },
                out _,
                ownerSid: ownerSid);

            if (reservedPlan is not null)
            {
                if (persisted)
                {
                    LaunchReservedAsyncDecisionBackfill(sandboxId, sandboxName ?? sandboxId, ownerSid, pipeline, reservedPlan);
                }
                else
                {
                    pipeline.ReleaseReservedDecisionDispatchSlot();
                }
            }

            if (pipeline.HasPendingSliceWork)
            {
                ArmPendingSliceFlushTimerIfNeeded(sandboxId, sandboxName, ownerSid, pipeline);
            }
            else
            {
                DisarmPendingSliceFlushTimer(sandboxId);
            }
        }
    }

    private void RecordHostMemoryUnmappedPeDetectionSignal(
        string sandboxId,
        string sandboxName,
        string? ownerSid,
        int processId,
        uint reason,
        string hostFilePath,
        MemoryArtifactIngestResult result,
        StaticCapabilityProfile? staticProfile = null)
    {
        if (!result.IsPe)
        {
            return;
        }

        SvMemoryPayloadReason payloadReason = (SvMemoryPayloadReason)reason;
        bool isAnomalousPeCapture = payloadReason switch
        {
            SvMemoryPayloadReason.RemotePeWrite => true,
            SvMemoryPayloadReason.HollowedImage => true,
            SvMemoryPayloadReason.HollowResumeDiff => true,
            SvMemoryPayloadReason.GhostingImage => true,
            SvMemoryPayloadReason.EarlyCascade => true,
            SvMemoryPayloadReason.RwToRxUnpack => !result.IsDotNet
                || staticProfile is { HasHighSpecificityMaliciousPrimitive: true },
            SvMemoryPayloadReason.DotNetAssembly => false,
            SvMemoryPayloadReason.AmsiFullScript => false,
            _ => false,
        };

        if (!isAnomalousPeCapture)
        {
            return;
        }

        var detailBuilder = new StringBuilder(256);
        detailBuilder.Append(string.Create(
            CultureInfo.InvariantCulture,
            $"pid={processId}, reason={payloadReason}, sections={result.SectionCount}, is64={result.Is64Bit}, isDotNet={result.IsDotNet}, sha256={result.Sha256Hex}, file={Path.GetFileName(hostFilePath)}"));
        AppendStaticProfileTagsToDetail(detailBuilder, staticProfile);

        var signal = new TelemetrySecuritySignal(
            Sequence: 0,
            TimestampUtc: DateTimeOffset.UtcNow,
            SignalCode: "HostUnmappedPeDetected",
            Category: "Memory",
            Severity: TelemetrySignalSeverity.High,
            TrustLevel: TelemetryTrustLevel.HostVerified,
            Score: 85,
            Summary: "Host memory inspection reconstructed an unbacked PE image from guest memory",
            Detail: detailBuilder.ToString(),
            ProcessName: null,
            ProcessId: 0,
            ProcessStartKey: 0,
            Source: TelemetrySource.HostAudit);

        EnqueueCoalescedHostSecuritySignal(sandboxId, sandboxName, ownerSid, signal);
    }

    private void RecordHostMemoryShellcodePrimitivesSignal(
        string sandboxId,
        string sandboxName,
        string? ownerSid,
        int processId,
        uint reason,
        string hostFilePath,
        MemoryArtifactIngestResult result,
        StaticCapabilityProfile? staticProfile)
    {
        if (staticProfile is null)
        {
            return;
        }

        SvMemoryPayloadReason payloadReason = (SvMemoryPayloadReason)reason;
        if (payloadReason == SvMemoryPayloadReason.DotNetAssembly)
        {
            return;
        }

        if (payloadReason == SvMemoryPayloadReason.AmsiFullScript)
        {
            if ((staticProfile.StructuralFlags & StaticStructuralAnomalies.ScriptAmsiOrEtwBypass) == 0
                && (staticProfile.CapabilityBits & StaticCapabilityBits.ScriptAmsiOrEtwBypass) == 0)
            {
                return;
            }

            var amsiDetail = new StringBuilder(256);
            amsiDetail.Append(string.Create(
                CultureInfo.InvariantCulture,
                $"pid={processId}, reason={payloadReason}, sha256={result.Sha256Hex}, file={Path.GetFileName(hostFilePath)}"));
            AppendStaticProfileTagsToDetail(amsiDetail, staticProfile);

            var amsiSignal = new TelemetrySecuritySignal(
                Sequence: 0,
                TimestampUtc: DateTimeOffset.UtcNow,
                SignalCode: "MemoryAmsiScriptAnalysis",
                Category: "Memory",
                Severity: TelemetrySignalSeverity.Critical,
                TrustLevel: TelemetryTrustLevel.HostVerified,
                Score: 95,
                Summary: "Host static analysis detected AMSI or ETW bypass primitives in captured script memory",
                Detail: amsiDetail.ToString(),
                ProcessName: null,
                ProcessId: 0,
                ProcessStartKey: 0,
                Source: TelemetrySource.HostAudit);

            EnqueueCoalescedHostSecuritySignal(sandboxId, sandboxName, ownerSid, amsiSignal);
            return;
        }

        const StaticStructuralAnomalies ShellcodeTier2Mask =
            StaticStructuralAnomalies.Tier2DirectSyscall
            | StaticStructuralAnomalies.Tier2PebAccess
            | StaticStructuralAnomalies.Tier2ApiHashLoop
            | StaticStructuralAnomalies.Tier2NzxorLoop
            | StaticStructuralAnomalies.Tier2StackStrings;
        if ((staticProfile.StructuralFlags & ShellcodeTier2Mask) == 0)
        {
            return;
        }

        var detailBuilder = new StringBuilder(256);
        detailBuilder.Append(string.Create(
            CultureInfo.InvariantCulture,
            $"pid={processId}, reason={payloadReason}, sha256={result.Sha256Hex}, file={Path.GetFileName(hostFilePath)}"));
        AppendStaticProfileTagsToDetail(detailBuilder, staticProfile);

        var signal = new TelemetrySecuritySignal(
            Sequence: 0,
            TimestampUtc: DateTimeOffset.UtcNow,
            SignalCode: "ShellcodeStaticPrimitives",
            Category: "Memory",
            Severity: TelemetrySignalSeverity.Critical,
            TrustLevel: TelemetryTrustLevel.HostVerified,
            Score: 95,
            Summary: "Host static disassembly detected shellcode evasion primitives in captured guest memory",
            Detail: detailBuilder.ToString(),
            ProcessName: null,
            ProcessId: 0,
            ProcessStartKey: 0,
            Source: TelemetrySource.HostAudit);

        EnqueueCoalescedHostSecuritySignal(sandboxId, sandboxName, ownerSid, signal);
    }

    private static void AppendStaticProfileTagsToDetail(
        StringBuilder detailBuilder,
        StaticCapabilityProfile? staticProfile)
    {
        if (staticProfile is null)
        {
            return;
        }

        if (staticProfile.HasHighSpecificityMaliciousPrimitive)
        {
            detailBuilder.Append(", high_spec=1");
        }

        if (staticProfile.StructuralFlags != StaticStructuralAnomalies.None)
        {
            string pipeDelimitedFlags = staticProfile.StructuralFlags
                .ToString()
                .Replace(", ", "|", StringComparison.Ordinal);
            detailBuilder.Append(", structuralFlags=").Append(pipeDelimitedFlags);
        }

        IReadOnlyList<string> capTags = StaticCapabilityProfile.FormatCompactCapabilityTags(
            staticProfile.CapabilityBits,
            staticProfile.StructuralFlags,
            maxTags: 6);
        if (capTags.Count > 0)
        {
            detailBuilder.Append(", caps=");
            for (int i = 0; i < capTags.Count; i++)
            {
                if (i > 0)
                {
                    detailBuilder.Append('|');
                }

                detailBuilder.Append(capTags[i]);
            }
        }

        if (staticProfile.AttckIds is { Count: > 0 } attckIds)
        {
            int count = Math.Min(attckIds.Count, 6);
            detailBuilder.Append(", attck=");
            for (int i = 0; i < count; i++)
            {
                if (i > 0)
                {
                    detailBuilder.Append('|');
                }

                detailBuilder.Append(attckIds[i]);
            }
        }
    }

    private StopDetectionFinalizationPlan FinalizeDetectionOnPersistentStopLocked(
        SandboxTelemetryDatabase db,
        string sandboxId,
        bool deferFinalReport)
    {
        if (db.IsForensicHoldActive && deferFinalReport)
        {
            return new StopDetectionFinalizationPlan(null, null, db.SandboxName, db.OwnerSid, false, false);
        }

        SandboxDetectionPipeline pipeline = GetOrCreatePipeline(sandboxId, db.SandboxName, db.OwnerSid);
        pipeline.EnsureHydrated(db);

        DetectionBatchOutput finalOutput = pipeline.FinalizeSessionEvaluation(DateTimeOffset.UtcNow);
        pipeline.PersistBatchOutput(db, finalOutput);

        AsyncDecisionDispatchPlan? reservedFinalPlan = null;
        if (finalOutput.AsyncDecisionPlan is not null
            && pipeline.TryReserveDecisionDispatch(finalOutput.AsyncDecisionPlan, out JuliusStateSnapshot? dispatchState))
        {
            db.SaveDetectionSessionState(dispatchState!);
            reservedFinalPlan = finalOutput.AsyncDecisionPlan;
        }

        bool shouldGenerateReport = !deferFinalReport && !db.IsForensicHoldActive;
        UserAiPreferences ownerPrefs = _modelVaultStore.GetUserAiPreferences(db.OwnerSid);
        bool hasRemoteAnalysisModel = !string.IsNullOrWhiteSpace(ownerPrefs.ActiveAnalysisModelProfileId)
            && !string.Equals(
                ownerPrefs.ActiveAnalysisModelProfileId,
                ModelVaultStore.BuiltInOfflineProfileId,
                StringComparison.OrdinalIgnoreCase);

        if (shouldGenerateReport && reservedFinalPlan is null && !hasRemoteAnalysisModel)
        {
            // Fast path: built-in offline decision + built-in offline report -> persist immediately (< 2 ms).
            GenerateDeterministicFinalReportSynchronouslyLocked(db, pipeline, DetectionReportKind.Final);
            return new StopDetectionFinalizationPlan(pipeline, null, db.SandboxName, db.OwnerSid, false, false);
        }

        return new StopDetectionFinalizationPlan(
            pipeline,
            reservedFinalPlan,
            db.SandboxName,
            db.OwnerSid,
            shouldGenerateReport,
            hasRemoteAnalysisModel);
    }

    internal async Task ExecuteReservedFinalDecisionAndBackfillAsync(
        string sandboxId,
        string sandboxName,
        string? ownerSid,
        SandboxDetectionPipeline pipeline,
        AsyncDecisionDispatchPlan plan,
        CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _disposed) != 0 || cancellationToken.IsCancellationRequested)
        {
            return;
        }

        JuliusModelAnswer? answer = await pipeline
            .QueryReservedFinalDecisionAsync(plan, cancellationToken)
            .ConfigureAwait(false);
        if (answer is null || Volatile.Read(ref _disposed) != 0 || cancellationToken.IsCancellationRequested)
        {
            return;
        }

        lock (GetIngestLock(sandboxId))
        {
            _ = TryExecuteWithDatabase(
                sandboxId,
                fallbackName: sandboxName,
                createIfMissing: false,
                preOpenGuard: null,
                db =>
                {
                    (int preLowest, double preLowestElapsed) = db.GetPreTargetLowestSafetyScore(
                        plan.BootSeq,
                        plan.TargetSliceIndex);
                    JuliusBackfillResult? backfill = pipeline.ApplyAsyncDecisionBackfill(
                        plan.BootSeq,
                        plan.TargetSliceIndex,
                        plan.PreviousScoreBeforeTarget,
                        answer,
                        isFinalEvaluationBackfill: true,
                        preTargetLowestSafetyScore: preLowest,
                        preTargetLowestElapsedSec: preLowestElapsed);
                    if (backfill is null)
                    {
                        return false;
                    }

                    db.ApplyAsyncModelBackfill(plan.BootSeq, backfill);
                    _archivedOverviewCache.TryRemove(sandboxId.Trim(), out _);
                    return true;
                },
                out _,
                ownerSid: ownerSid);
        }
    }

    private void GenerateDeterministicFinalReportSynchronouslyLocked(
        SandboxTelemetryDatabase db,
        SandboxDetectionPipeline pipeline,
        DetectionReportKind reportKind)
    {
        try
        {
            string effectiveLanguage = SandvisorLocalizer.EffectiveLanguage;
            DetectionAnalysisResponse analysis = db.GetDetectionAnalysis(
                new DetectionAnalysisRequest(
                    db.SandboxId,
                    null,
                    MaxSlices: 64,
                    MaxFindings: 128,
                    LanguageCode: effectiveLanguage),
                customRuleResolver: ResolveCustomRuleById);
            if (!analysis.HasData)
            {
                return;
            }

            TelemetrySummaryResponse summary = db.GetSummary(
                db.SandboxName,
                isRunning: false,
                isMonitoringEnabled: true,
                canOfflineScan: false);
            TelemetrySandboxOverviewItem overview = db.GetOverviewItem(
                isMonitoringEnabled: true,
                includePrimaryProcessIcon: false);

            int finalScore = analysis.CurrentSafetyScore ?? 100;
            int lowestScore = analysis.LowestSafetyScore ?? finalScore;
            DetectionVerdict verdict = analysis.Verdict;

            int highCritCount = 0;
            for (int i = 0; i < analysis.Findings.Count; i++)
            {
                if (analysis.Findings[i].Severity is TelemetrySignalSeverity.High or TelemetrySignalSeverity.Critical)
                {
                    highCritCount++;
                }
            }

            var kpi = new DetectionReportKpiDto(
                FinalSafetyScore: finalScore,
                LowestSafetyScore: lowestScore,
                LowestSafetyScoreElapsedSec: analysis.LowestSafetyScoreElapsedSec,
                ActiveElapsedSec: analysis.ActiveElapsedSec,
                ProcessCount: summary.ProcessCount,
                ArtifactCount: summary.ArtifactCount,
                FindingCount: analysis.Findings.Count,
                HighCriticalFindingCount: highCritCount,
                AttckTechniqueCount: analysis.AttckHits.Count,
                BlockedNetworkCount: overview.BlockedNetworkCount,
                PersistenceCount: overview.PersistenceCount,
                HasOfflineScan: summary.HasOfflineScan,
                IsForensicHold: summary.IsForensicHoldActive);

            var neroInput = new NeroReportInput(
                SandboxId: db.SandboxId,
                SandboxName: db.SandboxName,
                BootSeq: analysis.BootSeq,
                ReportKind: reportKind,
                LanguageCode: effectiveLanguage,
                StrictRedaction: true,
                FinalSafetyScore: finalScore,
                LowestSafetyScore: lowestScore,
                LowestSafetyScoreElapsedSec: analysis.LowestSafetyScoreElapsedSec,
                Verdict: verdict,
                HardCeiling: analysis.HardCeiling,
                ActiveElapsedSec: analysis.ActiveElapsedSec,
                HasCoverageGap: analysis.HasCoverageGap,
                CoverageGapReason: analysis.CoverageGapReason,
                BenignRadarAxes: analysis.BenignRadarAxes,
                MaliciousRadarAxes: analysis.MaliciousRadarAxes,
                Kpi: kpi,
                Findings: analysis.Findings,
                AttckHits: analysis.AttckHits,
                RecentSlices: analysis.Slices,
                StaticProfiles: pipeline.GetStaticProfileHighlights());

            NeroReportOutput output = NeroReportEngine.BuildDeterministicFallbackReport(
                neroInput,
                fallbackReason: null);

            var reportDto = new DetectionReportDto(
                ReportId: 0,
                BootSeq: analysis.BootSeq,
                GeneratedUtc: DateTimeOffset.UtcNow,
                ReportKind: reportKind,
                IsInterim: false,
                IsStaleAfterOfflineScan: false,
                ModelProfileId: null,
                ModelDisplayName: output.ModelDisplayName,
                IsDeterministicFallback: true,
                FallbackReason: null,
                FinalSafetyScore: output.FinalSafetyScore,
                LowestSafetyScore: output.LowestSafetyScore,
                Verdict: output.Verdict,
                Kpi: kpi,
                ExecutiveSummary: output.ExecutiveSummary,
                Sections: output.Sections,
                SummaryParagraphs: output.SummaryParagraphs,
                CitedFindingIds: output.CitedFindingIds,
                RecommendedActions: output.RecommendedActions);

            _ = db.SaveDetectionReport(reportDto);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogLifecycleReportGenerationWarning(_logger, db.SandboxId, reportKind, ex);
        }
    }

    private async Task TryGenerateLifecycleReportBestEffortAsync(
        string sandboxId,
        string sandboxName,
        string? ownerSid,
        DetectionReportKind reportKind,
        CancellationToken cancellationToken,
        ProcessTrustTable? trustTableOverride = null)
    {
        if (Volatile.Read(ref _disposed) != 0 || cancellationToken.IsCancellationRequested)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        bool hasLivePipeline = _pipelines.TryGetValue(trimmedId, out SandboxDetectionPipeline? existing);
        bool reservedStoppedSlot = false;
        if (!hasLivePipeline)
        {
            if (!_stoppedReportGenerationInFlight.TryAdd(trimmedId, 0))
            {
                return;
            }

            reservedStoppedSlot = true;
        }

        try
        {
            // Never insert a brand-new cached pipeline into _pipelines for a stopped sandbox.
            SandboxDetectionPipeline pipeline = existing
                ?? CreateTransientPipeline(trimmedId, sandboxName, ownerSid, trustTableOverride);
            _ = await GenerateReportWithDatabaseAsync(
                trimmedId,
                sandboxName,
                ownerSid,
                pipeline,
                reportKind,
                requestedBootSeq: null,
                languageCode: null,
                modelProfileIdOverride: null,
                enforceInterimCooldown: false,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogLifecycleReportGenerationWarning(_logger, trimmedId, reportKind, ex);
        }
        finally
        {
            if (reservedStoppedSlot)
            {
                _stoppedReportGenerationInFlight.TryRemove(trimmedId, out _);
            }
        }
    }

    private async Task<(bool Accepted, string? ErrorCode, string? ErrorMessage, DetectionReportDto? Report)>
        GenerateReportWithDatabaseAsync(
            string sandboxId,
            string sandboxName,
            string? ownerSid,
            SandboxDetectionPipeline pipeline,
            DetectionReportKind reportKind,
            int? requestedBootSeq,
            string? languageCode,
            string? modelProfileIdOverride,
            bool enforceInterimCooldown,
            CancellationToken cancellationToken)
    {
        List<string>? mappedHostPathPrefixes = null;
        void AddHostPrefix(string? rawHostPath)
        {
            if (string.IsNullOrWhiteSpace(rawHostPath))
            {
                return;
            }

            mappedHostPathPrefixes ??= [];
            if (!mappedHostPathPrefixes.Contains(rawHostPath, StringComparer.OrdinalIgnoreCase))
            {
                mappedHostPathPrefixes.Add(rawHostPath);
            }
        }

        if (_runtime.TryGetRunningSession(sandboxId.Trim(), out ActiveSandboxSession? runningSession)
            && runningSession is not null)
        {
            RunningSandboxInfo runningInfo = runningSession.ToRunningInfo();
            if (runningInfo.ActiveSharedFolders is { Count: > 0 } activeFolders)
            {
                for (int i = 0; i < activeFolders.Count; i++)
                {
                    AddHostPrefix(activeFolders[i].HostPath);
                }
            }

            if (runningInfo.ActiveSessionMounts is { Count: > 0 } activeMounts)
            {
                for (int i = 0; i < activeMounts.Count; i++)
                {
                    AddHostPrefix(activeMounts[i].HostPath);
                }
            }
        }

        try
        {
            SandboxProfile? profile = await _configStore
                .GetSandboxAsync(sandboxId.Trim(), cancellationToken)
                .ConfigureAwait(false);
            if (profile?.SharedFolders is { Count: > 0 } folders)
            {
                for (int i = 0; i < folders.Count; i++)
                {
                    AddHostPrefix(folders[i].HostPath);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Best-effort lookup; DiagnosticRedactor still strips host user profiles & credentials.
            LogLifecycleReportGenerationWarning(_logger, sandboxId, reportKind, ex);
        }

        if (mappedHostPathPrefixes is { Count: > 0 })
        {
            pipeline.SetMappedHostPathPrefixes(mappedHostPathPrefixes);
        }

        string effectiveReportLanguage = !string.IsNullOrWhiteSpace(languageCode)
            ? languageCode.Trim()
            : SandvisorLocalizer.EffectiveLanguage;

        return await pipeline.GenerateReportAsync(
            readSnapshot: () =>
            {
                if (!TryExecuteWithDatabase(
                    sandboxId,
                    fallbackName: sandboxName,
                    createIfMissing: false,
                    preOpenGuard: null,
                    db => (
                        Analysis: db.GetDetectionAnalysis(
                            new DetectionAnalysisRequest(
                                sandboxId,
                                requestedBootSeq,
                                MaxSlices: 64,
                                MaxFindings: 128,
                                LanguageCode: effectiveReportLanguage),
                            customRuleResolver: ResolveCustomRuleById),
                        Summary: db.GetSummary(
                            sandboxName,
                            isRunning: reportKind == DetectionReportKind.InterimSnapshot,
                            isMonitoringEnabled: true,
                            canOfflineScan: false),
                        Overview: db.GetOverviewItem(
                            isMonitoringEnabled: true,
                            includePrimaryProcessIcon: false),
                        DbOwnerSid: db.OwnerSid),
                    out (DetectionAnalysisResponse Analysis, TelemetrySummaryResponse Summary, TelemetrySandboxOverviewItem Overview, string? DbOwnerSid) snap,
                    ownerSid: ownerSid))
                {
                    return null;
                }

                return snap;
            },
            saveReport: draft =>
            {
                if (!TryExecuteWithDatabase(
                    sandboxId,
                    fallbackName: sandboxName,
                    createIfMissing: false,
                    preOpenGuard: null,
                    db => db.SaveDetectionReport(draft),
                    out long reportId,
                    ownerSid: ownerSid))
                {
                    return null;
                }

                _archivedOverviewCache.TryRemove(sandboxId.Trim(), out _);
                return reportId;
            },
            reportKind: reportKind,
            languageCode: languageCode,
            modelProfileIdOverride: modelProfileIdOverride,
            enforceInterimCooldown: enforceInterimCooldown,
            cancellationToken: cancellationToken,
            mappedHostPathPrefixes: mappedHostPathPrefixes).ConfigureAwait(false);
    }

    private void LaunchReservedAsyncDecisionBackfill(
        string sandboxId,
        string sandboxName,
        string? ownerSid,
        SandboxDetectionPipeline pipeline,
        AsyncDecisionDispatchPlan plan)
    {
        if (!TryGetDetectionToken(out CancellationToken detectionToken))
        {
            pipeline.ReleaseReservedDecisionDispatchSlot();
            return;
        }

        pipeline.LaunchReservedAsyncDecisionCall(
            plan,
            (bootSeq, targetSliceIdx, prevScore, modelAnswer, ct) =>
            {
                if (Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested)
                {
                    return Task.CompletedTask;
                }

                lock (GetIngestLock(sandboxId))
                {
                    if (Volatile.Read(ref _disposed) != 0
                        || ct.IsCancellationRequested
                        || !_pipelines.TryGetValue(sandboxId, out SandboxDetectionPipeline? activePipeline)
                        || !ReferenceEquals(activePipeline, pipeline)
                        || activePipeline.IsFinalized)
                    {
                        return Task.CompletedTask;
                    }

                    _ = TryExecuteWithDatabase(
                        sandboxId,
                        fallbackName: sandboxName,
                        createIfMissing: false,
                        preOpenGuard: null,
                        db =>
                        {
                            (int preLowest, double preLowestElapsed) = db.GetPreTargetLowestSafetyScore(
                                bootSeq,
                                targetSliceIdx);
                            JuliusBackfillResult? backfill = activePipeline.ApplyAsyncDecisionBackfill(
                                bootSeq,
                                targetSliceIdx,
                                prevScore,
                                modelAnswer,
                                isFinalEvaluationBackfill: false,
                                preTargetLowestSafetyScore: preLowest,
                                preTargetLowestElapsedSec: preLowestElapsed,
                                completedPlan: plan);
                            if (backfill is null)
                            {
                                return false;
                            }

                            db.ApplyAsyncModelBackfill(bootSeq, backfill);
                            return true;
                        },
                        out _,
                        ownerSid: ownerSid);
                }

                return Task.CompletedTask;
            },
            detectionToken);
    }

    private bool TryGetDetectionToken(out CancellationToken token)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            token = default;
            return false;
        }

        try
        {
            token = _detectionCts.Token;
            return !token.IsCancellationRequested;
        }
        catch (ObjectDisposedException)
        {
            token = default;
            return false;
        }
    }

    private async Task<(bool Authorized, bool Exists, string? KnownName, string? OwnerSid, ActiveSandboxSession? RunningSession)>
        ResolveSandboxAccessAsync(
            string trimmedId,
            CallerIdentityInfo caller,
            CancellationToken cancellationToken)
    {
        bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            && runningSession is not null;
        SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

        if (isRunning)
        {
            if (!IsAuthorizedForSession(caller, runningSession!))
            {
                return (false, true, runningSession!.Name, runningSession.OwnerSid, runningSession);
            }

            return (true, true, runningSession!.Name, runningSession.OwnerSid, runningSession);
        }

        if (profile is not null)
        {
            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return (false, true, profile.Name, profile.OwnerSid, null);
            }

            return (true, true, profile.Name, profile.OwnerSid, null);
        }

        if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
        {
            if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
            {
                return (false, true, null, dbOwnerSid, null);
            }

            return (true, true, null, dbOwnerSid, null);
        }

        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, trimmedId);
        if (File.Exists(dbPath))
        {
            return (IsAuthorizedForSandbox(caller, null), true, null, null, null);
        }

        return (true, false, null, null, null);
    }

    private void ArmPendingSliceFlushTimerIfNeeded(
        string sandboxId,
        string? sandboxName,
        string? ownerSid,
        SandboxDetectionPipeline pipeline)
    {
        if (Volatile.Read(ref _disposed) != 0
            || pipeline.IsFinalized
            || !pipeline.HasPendingSliceWork)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        PendingSliceFlushSlot slot = _pendingSliceFlushTimers.GetOrAdd(
            trimmedId,
            static _ => new PendingSliceFlushSlot());
        Timer? timerToArm = null;

        lock (slot.SyncRoot)
        {
            if (slot.Disposed)
            {
                return;
            }

            if (!string.IsNullOrWhiteSpace(sandboxName))
            {
                slot.LastSandboxName = sandboxName;
            }

            if (!string.IsNullOrWhiteSpace(ownerSid))
            {
                slot.LastOwnerSid = ownerSid;
            }

            if (slot.Armed)
            {
                return;
            }

            slot.Armed = true;
            slot.Timer ??= new Timer(
                static state =>
                {
                    (SandboxTelemetryCoordinator coord, string id) = ((SandboxTelemetryCoordinator, string))state!;
                    coord.RunTimerWork(id, coord.FlushPendingSliceIfDueCallback);
                },
                (this, trimmedId),
                Timeout.Infinite,
                Timeout.Infinite);
            timerToArm = slot.Timer;
        }

        if (timerToArm is not null)
        {
            try
            {
                timerToArm.Change(PendingSliceFlushDelayMs, Timeout.Infinite);
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private void DisarmPendingSliceFlushTimer(string sandboxId)
    {
        if (!_pendingSliceFlushTimers.TryGetValue(sandboxId.Trim(), out PendingSliceFlushSlot? slot))
        {
            return;
        }

        lock (slot.SyncRoot)
        {
            if (slot.Disposed || !slot.Armed)
            {
                return;
            }

            slot.Armed = false;
            try
            {
                slot.Timer?.Change(Timeout.Infinite, Timeout.Infinite);
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private void FlushPendingSliceIfDueCallback(string sandboxId)
    {
        if (Volatile.Read(ref _disposed) != 0
            || !_pendingSliceFlushTimers.TryGetValue(sandboxId, out PendingSliceFlushSlot? slot))
        {
            return;
        }

        string? sandboxName;
        string? ownerSid;
        lock (slot.SyncRoot)
        {
            if (slot.Disposed)
            {
                return;
            }

            slot.Armed = false;
            sandboxName = slot.LastSandboxName;
            ownerSid = slot.LastOwnerSid;
        }

        if (!HasSufficientTelemetryDiskSpace())
        {
            return;
        }

        // Preserve strict global lock order: _ingestLock -> SandboxDbSlot.SyncRoot.
        lock (GetIngestLock(sandboxId))
        {
            if (Volatile.Read(ref _disposed) != 0
                || !_pipelines.TryGetValue(sandboxId, out SandboxDetectionPipeline? pipeline))
            {
                return;
            }

            if (pipeline.IsFinalized || !pipeline.HasPendingSliceWork)
            {
                return;
            }

            AsyncDecisionDispatchPlan? reservedPlan = null;
            DateTimeOffset nowUtc = DateTimeOffset.UtcNow;

            bool ranWithExistingDb = TryExecuteWithDatabase(
                sandboxId,
                fallbackName: sandboxName,
                createIfMissing: false,
                preOpenGuard: null,
                db =>
                {
                    pipeline.EnsureHydrated(db);
                    DetectionBatchOutput? output = null;
                    if (!pipeline.TryFlushPendingSliceIfDue(nowUtc, out output)
                        || output is null)
                    {
                        return false;
                    }

                    pipeline.PersistBatchOutput(db, output);
                    if (output.AsyncDecisionPlan is not null
                        && pipeline.TryReserveDecisionDispatch(output.AsyncDecisionPlan, out JuliusStateSnapshot? dispatchState))
                    {
                        try
                        {
                            db.SaveDetectionSessionState(dispatchState!);
                            reservedPlan = output.AsyncDecisionPlan;
                        }
                        catch
                        {
                            pipeline.ReleaseReservedDecisionDispatchSlot();
                            throw;
                        }
                    }

                    return true;
                },
                out bool flushedExistingDb,
                ownerSid: ownerSid);

            DetectionBatchOutput? hostOnlyOutput = null;
            if (!ranWithExistingDb
                && _runtime.IsRunning(sandboxId)
                && pipeline.TryFlushPendingSliceIfDue(nowUtc, out hostOnlyOutput)
                && hostOnlyOutput is not null)
            {
                DetectionBatchOutput capturedHostOnlyOutput = hostOnlyOutput;
                bool persistedHostOnly = TryExecuteWithDatabase(
                    sandboxId,
                    fallbackName: sandboxName,
                    createIfMissing: true,
                    preOpenGuard: () => _runtime.IsRunning(sandboxId),
                    db =>
                    {
                        pipeline.PersistBatchOutput(db, capturedHostOnlyOutput);
                        if (capturedHostOnlyOutput.AsyncDecisionPlan is not null
                            && pipeline.TryReserveDecisionDispatch(capturedHostOnlyOutput.AsyncDecisionPlan, out JuliusStateSnapshot? dispatchState))
                        {
                            try
                            {
                                db.SaveDetectionSessionState(dispatchState!);
                                reservedPlan = capturedHostOnlyOutput.AsyncDecisionPlan;
                            }
                            catch
                            {
                                pipeline.ReleaseReservedDecisionDispatchSlot();
                                throw;
                            }
                        }

                        return true;
                    },
                    out _,
                    ownerSid: ownerSid);

                if (reservedPlan is not null && !persistedHostOnly)
                {
                    pipeline.ReleaseReservedDecisionDispatchSlot();
                    reservedPlan = null;
                }
            }
            else if (reservedPlan is not null && (!ranWithExistingDb || !flushedExistingDb))
            {
                pipeline.ReleaseReservedDecisionDispatchSlot();
                reservedPlan = null;
            }

            if (reservedPlan is not null)
            {
                LaunchReservedAsyncDecisionBackfill(sandboxId, sandboxName ?? sandboxId, ownerSid, pipeline, reservedPlan);
            }

            if (!pipeline.IsFinalized && pipeline.HasPendingSliceWork)
            {
                ArmPendingSliceFlushTimerIfNeeded(sandboxId, sandboxName, ownerSid, pipeline);
            }
        }
    }

    private OpenRule? ResolveCustomRuleById(string ruleId)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return null;
        }

        IReadOnlyList<OpenRuleSet> sets = _rulePackManager.GetActiveRuleSets();
        for (int s = 0; s < sets.Count; s++)
        {
            OpenRuleSet ruleSet = sets[s];
            if (ruleSet.Layer != Sandvisor.Matcher.OpenRules.AstaRuleLayer.Custom)
            {
                continue;
            }

            IReadOnlyList<OpenRule> rules = ruleSet.Rules;
            for (int r = 0; r < rules.Count; r++)
            {
                if (string.Equals(rules[r].Id, ruleId, StringComparison.OrdinalIgnoreCase))
                {
                    return rules[r];
                }
            }
        }

        return null;
    }

    private static void RecordOfflineStaticProfiles(
        SandboxDetectionPipeline pipeline,
        OfflineDiffResult diff)
    {
        if (diff.OfflineStaticProfilesByPath is not { Count: > 0 } profiles)
        {
            return;
        }

        foreach (KeyValuePair<string, StaticCapabilityProfile> pair in profiles)
        {
            if (pair.Value is null)
            {
                continue;
            }

            StaticCapabilityProfile bound = string.IsNullOrWhiteSpace(pair.Key)
                ? pair.Value
                : pair.Value with { GuestPathOrArtifactRef = pair.Key.Trim() };
            pipeline.RecordStaticCapabilityProfile(bound);
        }
    }

    private List<string>? CollectRunningSessionMappedHostPathPrefixes(string sandboxId)
    {
        if (!_runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? runningSession)
            || runningSession is null)
        {
            return null;
        }

        List<string>? prefixes = null;
        void AddPrefix(string? rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return;
            }

            prefixes ??= [];
            if (!prefixes.Contains(rawPath, StringComparer.OrdinalIgnoreCase))
            {
                prefixes.Add(rawPath);
            }
        }

        RunningSandboxInfo runningInfo = runningSession.ToRunningInfo();
        if (runningInfo.ActiveSharedFolders is { Count: > 0 } activeFolders)
        {
            for (int i = 0; i < activeFolders.Count; i++)
            {
                AddPrefix(activeFolders[i].HostPath);
            }
        }

        if (runningInfo.ActiveSessionMounts is { Count: > 0 } activeMounts)
        {
            for (int i = 0; i < activeMounts.Count; i++)
            {
                AddPrefix(activeMounts[i].HostPath);
            }
        }

        IReadOnlyList<ActiveVirtualPlan9Mount> virtualMounts = runningSession.GetVirtualPlan9MountsSnapshot();
        for (int i = 0; i < virtualMounts.Count; i++)
        {
            AddPrefix(virtualMounts[i].HostPath);
            AddPrefix(virtualMounts[i].ConfiguredHostPath);
        }

        return prefixes;
    }

    private List<string>? CollectRunningSessionPlan9GuestMountPoints(string sandboxId)
    {
        if (!_runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? runningSession)
            || runningSession is null)
        {
            return null;
        }

        List<string>? guestMounts = null;
        void AddMount(string? rawMount)
        {
            if (string.IsNullOrWhiteSpace(rawMount))
            {
                return;
            }

            guestMounts ??= [];
            if (!guestMounts.Contains(rawMount, StringComparer.OrdinalIgnoreCase))
            {
                guestMounts.Add(rawMount);
            }
        }

        RunningSandboxInfo runningInfo = runningSession.ToRunningInfo();
        if (runningInfo.ActiveSharedFolders is { Count: > 0 } activeFolders)
        {
            for (int i = 0; i < activeFolders.Count; i++)
            {
                AddMount(activeFolders[i].GuestMountPath);
            }
        }

        if (runningInfo.ActiveSessionMounts is { Count: > 0 } activeMounts)
        {
            for (int i = 0; i < activeMounts.Count; i++)
            {
                AddMount(activeMounts[i].GuestMountPath);
            }
        }

        IReadOnlyList<ActiveVirtualPlan9Mount> virtualMounts = runningSession.GetVirtualPlan9MountsSnapshot();
        for (int i = 0; i < virtualMounts.Count; i++)
        {
            AddMount(virtualMounts[i].GuestMountPoint);
        }

        return guestMounts;
    }

    private void ClearDetectionRuntimeState(string sandboxId)
    {
        lock (GetIngestLock(sandboxId))
        {
            if (_hostCoalescers.TryRemove(sandboxId, out HostFeedCoalescer? coalescer))
            {
                coalescer.Dispose();
            }

            DetectionBatchOutput? releasedMatches = null;
            if (_pipelines.TryRemove(sandboxId, out SandboxDetectionPipeline? removed))
            {
                // Reboot, hibernation, and forensic hold detach the pipeline without a final evaluation.
                // Matches still waiting for a process identity must be stored as findings, not dropped.
                _ = removed.TryReleaseHeldMatches(DateTimeOffset.UtcNow, out releasedMatches);
                removed.MarkFinalized();
            }

            // Dispose and remove the pending slice flush timer INSIDE GetIngestLock after
            // pipeline finalization so concurrent ingest/HCN threads cannot re-arm an orphaned timer.
            if (_pendingSliceFlushTimers.TryRemove(sandboxId, out PendingSliceFlushSlot? flushSlot))
            {
                flushSlot.Dispose();
            }

            if (releasedMatches is not null)
            {
                _ = TryExecuteWithDatabase(
                    sandboxId,
                    fallbackName: null,
                    createIfMissing: false,
                    preOpenGuard: null,
                    db =>
                    {
                        removed!.PersistBatchOutput(db, releasedMatches);
                        return true;
                    },
                    out _);
            }
        }
    }

    private void DisposeDetectionResources()
    {
        try
        {
            _detectionCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        foreach (HostFeedCoalescer coalescer in _hostCoalescers.Values)
        {
            coalescer.Dispose();
        }

        _hostCoalescers.Clear();

        foreach (PendingSliceFlushSlot flushSlot in _pendingSliceFlushTimers.Values)
        {
            flushSlot.Dispose();
        }

        _pendingSliceFlushTimers.Clear();
        _pipelines.Clear();
        _preVerifiedLaunchSignatures.Clear();
        _processTrustTables.Clear();
        _stoppedReportGenerationInFlight.Clear();
        _ingestLocks.Clear();
        _detectionCts.Dispose();
    }

    private static DetectionAnalysisResponse BuildEmptyDetectionAnalysisResponse(
        string sandboxId,
        int bootSeq,
        string activeDecisionModelName,
        bool isUsingOfflineBaseline)
    {
        var benign = new DetectionRadarAxisDto[DetectionRadarAxes.BenignKeys.Count];
        for (int i = 0; i < DetectionRadarAxes.BenignKeys.Count; i++)
        {
            benign[i] = new DetectionRadarAxisDto(DetectionRadarAxes.BenignKeys[i], 0);
        }

        var malicious = new DetectionRadarAxisDto[DetectionRadarAxes.MaliciousKeys.Count];
        for (int i = 0; i < DetectionRadarAxes.MaliciousKeys.Count; i++)
        {
            malicious[i] = new DetectionRadarAxisDto(DetectionRadarAxes.MaliciousKeys[i], 0);
        }

        return new DetectionAnalysisResponse(
            SandboxId: sandboxId,
            BootSeq: Math.Max(1, bootSeq),
            AnalysisRevision: 0,
            HasData: false,
            IsLegacyUnscored: false,
            CurrentSafetyScore: null,
            LowestSafetyScore: null,
            LowestSafetyScoreElapsedSec: 0.0,
            Verdict: DetectionVerdict.Unknown,
            HardCeiling: 100,
            HasCoverageGap: false,
            CoverageGapReason: null,
            ActiveElapsedSec: 0.0,
            BenignRadarAxes: benign,
            MaliciousRadarAxes: malicious,
            AttckHits: [],
            Slices: [],
            Findings: [],
            ActiveDecisionModelName: activeDecisionModelName,
            IsUsingOfflineBaseline: isUsingOfflineBaseline,
            DecisionCallsUsed: 0,
            DecisionCallBudget: JuliusScoringEngine.DefaultDecisionCallBudget);
    }

    [LoggerMessage(
        EventId = 2328,
        Message = "Could not save telemetry of sandbox {SandboxId}; the events of this batch are lost.")]
    private static partial void LogTelemetryTimerFailed(
        ILogger logger,
        LogLevel level,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2631,
        Level = LogLevel.Warning,
        Message = "Lifecycle report generation ({ReportKind}) failed for sandbox {SandboxId}.")]
    private static partial void LogLifecycleReportGenerationWarning(
        ILogger logger,
        string sandboxId,
        DetectionReportKind reportKind,
        Exception exception);
}
