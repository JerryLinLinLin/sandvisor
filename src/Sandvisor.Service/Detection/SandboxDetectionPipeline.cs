using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Orchestration;
using CoreAstaRuleLayer = Sandvisor.Core.Detection.AstaRuleLayer;
using MatcherAstaRuleLayer = Sandvisor.Matcher.OpenRules.AstaRuleLayer;

namespace Sandvisor.Service.Detection;

internal sealed record DetectionBatchOutput(
    int BootSeq,
    IReadOnlyList<OpenRuleSession.StartMarker> DirtyProcessMarkers,
    IReadOnlyList<DetectionFindingDto> Findings,
    DetectionSliceDto? Slice,
    JuliusStateSnapshot? UpdatedState,
    IReadOnlyList<ProcessSignalRollupRecord> ProcessRollups,
    bool HasCoverageGap,
    string? CoverageGapReason,
    AsyncDecisionDispatchPlan? AsyncDecisionPlan);

internal sealed record AsyncDecisionDispatchPlan(
    int BootSeq,
    int TargetSliceIndex,
    int PreviousScoreBeforeTarget,
    string ZeroGuestStringPrompt,
    string TriggerReason,
    bool IsFinalEvaluation = false,
    bool TriggeredFirstCriticalBypass = false);

/// <summary>
/// Per-sandbox real-time detection runtime orchestrator combining <see cref="AstaRuleBatchEvaluator"/>
/// (deterministic streaming rules), <see cref="JuliusScoringEngine"/> (non-monotonic 100-&gt;0 safety
/// scoring, 12-axis dual radar, and async decision-model backfill), and <see cref="NeroReportEngine"/>
/// (evidence-grounded final, forensic-hold, and interim reports).
/// All mutations are invoked strictly under the coordinator's per-sandbox ingestion lock;
/// <c>Asta</c> + <c>Julius</c> evaluate in memory BEFORE SQLite write transactions.
/// </summary>
internal sealed partial class SandboxDetectionPipeline
{
    private const double RegularSliceWindowSeconds = 5.0;
    private const double HighSeveritySliceThrottleSeconds = 1.0;
    private const double MaxActiveStepPerBatchSeconds = 15.0;
    private const int MaxRetainedBackfillSlices = 64;
    private const int MultiPackMarkerMagic = 0x31505653; // "SVP1"

    private static readonly TimeSpan s_interimReportCooldown = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_finalDecisionTimeout = TimeSpan.FromSeconds(10);

    private sealed record DirectHostSignalCandidate(
        TelemetrySecuritySignal Signal,
        string MappedSignalCode,
        DetectionFindingDto FallbackFinding);

    private sealed class ProcessRollupAccumulator
    {
        public TelemetrySignalSeverity MaxSeverity = TelemetrySignalSeverity.Info;

        public int TotalCount;

        public List<string> TopBadges { get; } = [];
    }

    private readonly string _sandboxId;
    private readonly RulePackManager _rulePackManager;
    private readonly ModelVaultStore _modelVaultStore;
    private readonly ModelProtocolClients _protocolClients;
    private readonly NeroReportEngine _neroReportEngine;
    private readonly ILogger _logger;
    private readonly Func<long> _timestampProvider;
    private readonly DetectionEventAdapter _adapter;

    private readonly Dictionary<string, DetectionFindingDto> _sessionFindings =
        new(StringComparer.Ordinal);
    private readonly Dictionary<string, JuliusFindingInput> _sessionJuliusFindings =
        new(StringComparer.Ordinal);
    private readonly Dictionary<string, ProcessRollupAccumulator> _processRollups =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly List<JuliusFindingInput> _pendingSliceFindings = [];
    private readonly List<JuliusBackfillSliceRecord> _backfillHistory = [];
    private readonly HashSet<string> _observedBenignFeatures = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, double> _offlineFileEntropiesByPath = new(StringComparer.OrdinalIgnoreCase);

    private string _sandboxName;
    private string? _ownerSid;
    private int _bootSeq;
    private long _ruleSelectionRevision;
    private AstaRuleBatchEvaluator _evaluator;
    private JuliusStateSnapshot _juliusState;
    private bool _hydratedFromDatabase;
    private bool _finalized;
    private int _nextSliceIndex;
    private long? _lastActiveSliceTimestamp;
    private DateTimeOffset? _pendingSliceStartUtc;
    private DateTimeOffset? _pendingSliceEndUtc;
    private int _pendingProcessCount;
    private int _pendingFileMutationCount;
    private int _pendingRegistryPersistenceCount;
    private int _pendingNetworkExternalCount;
    private int _pendingBlockedNetworkCount;
    private int _pendingApiSuspiciousCount;
    private int _pendingSignalHighCriticalCount;
    private bool _pendingHasHostVerifiedTamper;
    private bool _pendingHasHighSeverityHit;
    private bool _pendingIsPartial;
    private bool _pendingIsCriticalPartial;
    private string? _pendingGapReason;
    private int _decisionCallInFlight;
    private int _reportGenerationInFlight;
    private long _lastInterimReportTimestampUtcTicks;

    public SandboxDetectionPipeline(
        string sandboxId,
        string sandboxName,
        string? ownerSid,
        RulePackManager rulePackManager,
        ModelVaultStore modelVaultStore,
        ModelProtocolClients protocolClients,
        NeroReportEngine neroReportEngine,
        ILogger? logger = null,
        Func<long>? timestampProvider = null,
        ProcessTrustTable? processTrustTable = null,
        HostAuthenticodeVerifier? authenticodeVerifier = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(rulePackManager);
        ArgumentNullException.ThrowIfNull(modelVaultStore);
        ArgumentNullException.ThrowIfNull(protocolClients);
        ArgumentNullException.ThrowIfNull(neroReportEngine);

        _sandboxId = sandboxId.Trim();
        _sandboxName = string.IsNullOrWhiteSpace(sandboxName) ? _sandboxId : sandboxName.Trim();
        _ownerSid = string.IsNullOrWhiteSpace(ownerSid) ? null : ownerSid.Trim();
        _rulePackManager = rulePackManager;
        _modelVaultStore = modelVaultStore;
        _protocolClients = protocolClients;
        _neroReportEngine = neroReportEngine;
        _logger = logger ?? NullLogger.Instance;
        _timestampProvider = timestampProvider ?? Stopwatch.GetTimestamp;
        _processTrustTable = processTrustTable ?? new ProcessTrustTable();
        _authenticodeVerifier = authenticodeVerifier;

        _bootSeq = 1;
        _adapter = new DetectionEventAdapter(_bootSeq);
        _adapter.AttachVerifiedLocalAppDataBrowserChecker(IsHostVerifiedLocalAppDataBrowser);
        _ruleSelectionRevision = _rulePackManager.SelectionRevision;
        _evaluator = new AstaRuleBatchEvaluator(_rulePackManager.GetActiveRuleSets());
        _juliusState = new JuliusStateSnapshot(BootSeq: _bootSeq);
    }

    public string SandboxId => _sandboxId;

    public int BootSeq => _bootSeq;

    public string? OwnerSid => _ownerSid;

    public bool IsFinalized => _finalized;

    internal void MarkFinalized() => _finalized = true;

    public bool IsReportGenerationInProgress => Volatile.Read(ref _reportGenerationInFlight) != 0;

    public int GetInterimCooldownRemainingSeconds()
    {
        long lastTicks = Volatile.Read(ref _lastInterimReportTimestampUtcTicks);
        if (lastTicks <= 0)
        {
            return 0;
        }

        TimeSpan elapsed = DateTimeOffset.UtcNow - new DateTimeOffset(lastTicks, TimeSpan.Zero);
        if (elapsed >= s_interimReportCooldown)
        {
            return 0;
        }

        return Math.Max(1, (int)Math.Ceiling((s_interimReportCooldown - elapsed).TotalSeconds));
    }

    public void UpdateMetadata(string? sandboxName, string? ownerSid)
    {
        if (!string.IsNullOrWhiteSpace(sandboxName))
        {
            _sandboxName = sandboxName.Trim();
        }

        if (!string.IsNullOrWhiteSpace(ownerSid))
        {
            _ownerSid = ownerSid.Trim();
        }
    }

    public void RegisterPlan9SharePrefix(string prefix) => _adapter.RegisterPlan9SharePrefix(prefix);

    public void SyncPlan9SharePrefixes(IEnumerable<string>? prefixes) => _adapter.SyncPlan9SharePrefixes(prefixes);

    /// <summary>
    /// Hydrates in-memory <c>Asta</c> markers, <c>Julius</c> scoring state, prior findings,
    /// and slice index from <paramref name="db"/> if not yet restored or if <c>boot_seq</c> advanced.
    /// </summary>
    public void EnsureHydrated(SandboxTelemetryDatabase db)
    {
        ArgumentNullException.ThrowIfNull(db);

        int dbBootSeq = Math.Max(1, db.CurrentBootSeq);
        long currentRuleRev = _rulePackManager.SelectionRevision;
        bool bootChanged = _hydratedFromDatabase && dbBootSeq != _bootSeq;
        bool rulesChanged = currentRuleRev != _ruleSelectionRevision;

        if (!_hydratedFromDatabase || bootChanged)
        {
            _bootSeq = dbBootSeq;
            _ruleSelectionRevision = currentRuleRev;
            _evaluator = new AstaRuleBatchEvaluator(_rulePackManager.GetActiveRuleSets());
            _adapter.ResetForBoot(_bootSeq);
            if (bootChanged)
            {
                _processTrustTable.ResetForNewBoot();
            }

            ResetPendingSliceAccumulators();
            _sessionFindings.Clear();
            _sessionJuliusFindings.Clear();
            _backfillHistory.Clear();
            _observedBenignFeatures.Clear();
            _processRollups.Clear();
            _offlineFileEntropiesByPath.Clear();
            _offlineFileSignaturesByPath.Clear();
            _finalized = false;
            _lastActiveSliceTimestamp = null;

            // Seed existing boot processes (ordered by StartedAtUtc ASC) so ExecutionTreeGroup
            // attribution and lsass.exe PID tracking survive .vmrs resume and service restarts.
            List<TelemetryProcessRecord> existingProcesses = db.LoadBootProcesses(_bootSeq);
            for (int i = 0; i < existingProcesses.Count; i++)
            {
                _adapter.SeedProcessFromDb(existingProcesses[i]);
            }

            // Restore persisted Asta process start markers with per-pack Kleene pending bitmaps.
            List<OpenRuleSession.StartMarker> persistedMarkers = db.LoadAstaProcessMarkers(_bootSeq);
            if (persistedMarkers.Count > 0)
            {
                RestoreMarkersIntoEvaluator(_evaluator, persistedMarkers);
            }

            // Restore persisted Julius session state.
            JuliusStateSnapshot? persistedState = db.LoadDetectionSessionState(_bootSeq);
            _juliusState = persistedState is not null
                ? persistedState with { BootSeq = _bootSeq }
                : new JuliusStateSnapshot(BootSeq: _bootSeq);

            // Restore prior findings, benign feature set, and slice index for this boot.
            List<DetectionFindingDto> existingFindings = db.LoadDetectionFindings(_bootSeq);
            for (int i = 0; i < existingFindings.Count; i++)
            {
                DetectionFindingDto f = existingFindings[i];
                _sessionFindings[f.FindingId] = f;
                _sessionJuliusFindings[f.FindingId] = ConvertFindingDtoToJuliusInput(f);
                if (f.Layer != CoreAstaRuleLayer.Custom
                    && RuleCatalogMetadata.TryGet(f.RuleId, out RuleCatalogEntry? catalogEntry)
                    && catalogEntry is not null)
                {
                    TrackBenignFeatures(catalogEntry);
                }

                if (string.Equals(f.RuleId, "HostAudit.GuestAgentBinaryTamperedOnDisk", StringComparison.OrdinalIgnoreCase))
                {
                    _adapter.MarkGuestAgentDiskTamperEmitted();
                }
            }

            List<DetectionSliceDto> existingSlices = db.LoadDetectionSlices(_bootSeq);
            _nextSliceIndex = existingSlices.Count > 0 ? existingSlices[^1].SliceIndex + 1 : 0;
            if (existingSlices.Count > 0)
            {
                _lastActiveSliceTimestamp = _timestampProvider();
            }

            Dictionary<string, ProcessSignalRollupRecord> rollups = db.LoadProcessSignalRollups();
            foreach (KeyValuePair<string, ProcessSignalRollupRecord> pair in rollups)
            {
                var acc = new ProcessRollupAccumulator
                {
                    MaxSeverity = pair.Value.MaxSeverity,
                    TotalCount = pair.Value.TotalCount,
                };
                if (pair.Value.TopBadges is { Count: > 0 })
                {
                    acc.TopBadges.AddRange(pair.Value.TopBadges);
                }

                _processRollups[pair.Key] = acc;
            }

            // Sync decision model metadata into DB meta for UI visibility.
            (ModelProfileSummaryDto? activeModel, _) = _modelVaultStore.GetActiveDecisionMetadata(_ownerSid);
            db.SetDecisionModelMetadata(
                activeDecisionModelName: activeModel?.DisplayName ?? "Offline Baseline",
                isUsingOfflineBaseline: activeModel is null,
                decisionCallBudget: JuliusScoringEngine.DefaultDecisionCallBudget);

            _hydratedFromDatabase = true;
        }
        else if (rulesChanged)
        {
            // Hot-swap evaluator when admin toggled or imported rule packs, preserving start markers.
            List<OpenRuleSession.StartMarker> currentMarkers = CaptureMergedMarkers(_evaluator);
            _ruleSelectionRevision = currentRuleRev;
            _evaluator = new AstaRuleBatchEvaluator(_rulePackManager.GetActiveRuleSets());
            if (currentMarkers.Count > 0)
            {
                RestoreMarkersIntoEvaluator(_evaluator, currentMarkers);
            }
        }
    }

    public DetectionBatchOutput EvaluateGuestBatch(GuestTelemetryBatch batch)
    {
        ArgumentNullException.ThrowIfNull(batch);

        List<SignatureAnomalyDescriptor>? signatureAnomalies = PreEvaluateGuestBatchTrust(batch);

        EventCategoryMask gapMask = _adapter.ComputePreBatchGapMask(batch);
        var events = new List<OpenEvent>();
        var coincidences = new List<HookCoincidenceSignal>();
        _adapter.AdaptGuestBatch(batch, events, coincidences);

        UpdatePendingCountersFromGuestBatch(batch);

        DateTimeOffset batchNow = ResolveBatchTimestamp(events);
        return EvaluateAdaptedEventsCore(
            events,
            gapMask,
            coincidences,
            batchNow,
            forceFlushSlice: (_nextSliceIndex == 0 && (events.Count > 0 || coincidences.Count > 0))
                || (signatureAnomalies is { Count: > 0 }),
            isFinalEvaluation: false,
            signatureAnomalies: signatureAnomalies);
    }

    public DetectionBatchOutput EvaluateHostFeedBatch(
        IReadOnlyList<TelemetryNetworkEvent>? hostNetworkEvents,
        IReadOnlyList<TelemetrySecuritySignal>? hostSecuritySignals,
        bool forceFlush)
    {
        var events = new List<OpenEvent>();
        _adapter.AdaptHostEvents(hostNetworkEvents, hostSecuritySignals, events);

        bool hasCriticalTamper = false;
        if (hostNetworkEvents is { Count: > 0 })
        {
            for (int i = 0; i < hostNetworkEvents.Count; i++)
            {
                if (hostNetworkEvents[i].IsBlocked)
                {
                    _pendingBlockedNetworkCount++;
                }
                else
                {
                    _pendingNetworkExternalCount++;
                }
            }
        }

        var directHostCandidates = new List<DirectHostSignalCandidate>();
        if (hostSecuritySignals is { Count: > 0 })
        {
            for (int i = 0; i < hostSecuritySignals.Count; i++)
            {
                TelemetrySecuritySignal sig = hostSecuritySignals[i];
                if (sig.Severity >= TelemetrySignalSeverity.High)
                {
                    _pendingSignalHighCriticalCount++;
                }

                if (sig.Severity == TelemetrySignalSeverity.Critical
                    || string.Equals(sig.Category, "Tamper", StringComparison.OrdinalIgnoreCase))
                {
                    hasCriticalTamper = true;
                    _pendingHasHostVerifiedTamper = true;
                    _pendingHasHighSeverityHit = true;

                    // Prepare direct fallback finding; EvaluateAdaptedEventsCore emits it ONLY if
                    // no Asta host.signal rule already matched this signal.
                    string mappedCode = DetectionEventAdapter.ResolveMappedHostSignalCode(sig.SignalCode);
                    DetectionFindingDto direct = BuildDirectHostSignalFinding(sig);
                    directHostCandidates.Add(new DirectHostSignalCandidate(sig, mappedCode, direct));
                }
            }
        }

        DateTimeOffset now = ResolveBatchTimestamp(events);
        return EvaluateAdaptedEventsCore(
            events,
            preBatchGaps: EventCategoryMask.None,
            coincidences: null,
            batchTimestampUtc: now,
            forceFlushSlice: forceFlush || hasCriticalTamper,
            isFinalEvaluation: false,
            directHostCandidates: directHostCandidates);
    }

    public DetectionBatchOutput EvaluateOfflineDiff(
        OfflineDiffResult diff,
        DateTimeOffset scannedAtUtc,
        bool isFinalEvaluation)
    {
        ArgumentNullException.ThrowIfNull(diff);

        if (diff.FileEntropiesByPath is { Count: > 0 } entropies)
        {
            foreach (KeyValuePair<string, double> pair in entropies)
            {
                if (!string.IsNullOrWhiteSpace(pair.Key) && double.IsFinite(pair.Value))
                {
                    _offlineFileEntropiesByPath[pair.Key.Trim()] = pair.Value;
                }
            }
        }

        if (diff.OfflineFileSignaturesByPath is { Count: > 0 } offlineSigs)
        {
            foreach (KeyValuePair<string, OfflineDiskSignatureSnapshot> pair in offlineSigs)
            {
                if (!string.IsNullOrWhiteSpace(pair.Key) && pair.Value is not null)
                {
                    _offlineFileSignaturesByPath[pair.Key.Trim()] = pair.Value;
                }
            }
        }

        var events = new List<OpenEvent>();
        _adapter.AdaptOfflineDiff(diff, scannedAtUtc, events);

        _pendingFileMutationCount += diff.Files.Count;
        if (diff.RegistryChanges is { Count: > 0 })
        {
            for (int i = 0; i < diff.RegistryChanges.Count; i++)
            {
                if (diff.RegistryChanges[i].IsPersistence)
                {
                    _pendingRegistryPersistenceCount++;
                }
            }
        }

        if (diff.GuestAgentBinaryTampered || diff.GuestAgentServiceTampered)
        {
            _pendingHasHostVerifiedTamper = true;
            _pendingHasHighSeverityHit = true;
        }

        return EvaluateAdaptedEventsCore(
            events,
            preBatchGaps: EventCategoryMask.None,
            coincidences: null,
            batchTimestampUtc: scannedAtUtc,
            forceFlushSlice: true,
            isFinalEvaluation: isFinalEvaluation);
    }

    public DetectionBatchOutput FinalizeSessionEvaluation(DateTimeOffset stoppedAtUtc)
    {
        return EvaluateAdaptedEventsCore(
            events: [],
            preBatchGaps: EventCategoryMask.None,
            coincidences: null,
            batchTimestampUtc: stoppedAtUtc,
            forceFlushSlice: true,
            isFinalEvaluation: true);
    }

    public void PersistBatchOutput(SandboxTelemetryDatabase db, DetectionBatchOutput output)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(output);

        if (output.DirtyProcessMarkers.Count > 0)
        {
            db.SaveAstaProcessMarkers(output.DirtyProcessMarkers, output.BootSeq);
        }

        if (output.Findings.Count > 0)
        {
            db.UpsertDetectionFindings(output.Findings, additiveOccurrences: false);
        }

        if (output.Slice is not null)
        {
            db.AppendDetectionSlice(output.BootSeq, output.Slice, output.UpdatedState);
        }
        else if (output.UpdatedState is not null)
        {
            db.SaveDetectionSessionState(output.UpdatedState);
        }

        if (output.ProcessRollups.Count > 0)
        {
            db.UpsertProcessSignalRollups(output.ProcessRollups);
        }

        if (output.HasCoverageGap)
        {
            db.SetCoverageGap(true, output.CoverageGapReason);
        }
    }

    /// <summary>
    /// Reserves the remote decision-model dispatch slot and commits dispatch-time budget/throttle
    /// state (<c>DecisionCallsUsed</c>, <c>LastDecisionRequestElapsedSec</c>, and
    /// <c>HasUsedFirstCriticalBypass</c>) BEFORE any HTTP I/O so failed/429/timed-out requests
    /// cannot bypass the 24-call budget or 10-second throttle.
    /// Must be invoked under the per-sandbox ingestion lock.
    /// </summary>
    public bool TryReserveDecisionDispatch(
        AsyncDecisionDispatchPlan plan,
        out JuliusStateSnapshot? stateToPersist)
    {
        ArgumentNullException.ThrowIfNull(plan);
        stateToPersist = null;

        if (plan.BootSeq != _bootSeq || (_finalized && !plan.IsFinalEvaluation))
        {
            return false;
        }

        int windowCallsUsed = JuliusScoringEngine.CountCallsInSlidingWindow(
            _juliusState.RecentDecisionCallElapsedSecs,
            _juliusState.ActiveElapsedSec,
            _juliusState.DecisionCallsUsed);
        if (windowCallsUsed >= JuliusScoringEngine.DefaultDecisionCallBudget)
        {
            return false;
        }

        // Zero cross-SID fallback: if owner has no remote LiveDecision profile configured, stay offline.
        (ModelProfileSummaryDto? activeProfile, _) = _modelVaultStore.GetActiveDecisionMetadata(_ownerSid);
        if (activeProfile is null)
        {
            return false;
        }

        if (!plan.IsFinalEvaluation
            && Interlocked.CompareExchange(ref _decisionCallInFlight, 1, 0) != 0)
        {
            return false;
        }

        List<double> updatedRecentCalls = JuliusScoringEngine.AppendAndPruneSlidingWindowCall(
            _juliusState.RecentDecisionCallElapsedSecs,
            _juliusState.ActiveElapsedSec,
            JuliusScoringEngine.DefaultDecisionCallBudget);

        _juliusState = _juliusState with
        {
            DecisionCallsUsed = checked(_juliusState.DecisionCallsUsed + 1),
            LastDecisionRequestElapsedSec = _juliusState.ActiveElapsedSec,
            HasUsedFirstCriticalBypass = _juliusState.HasUsedFirstCriticalBypass || plan.TriggeredFirstCriticalBypass,
            RecentDecisionCallElapsedSecs = updatedRecentCalls,
        };
        stateToPersist = _juliusState;
        return true;
    }

    public void ReleaseReservedDecisionDispatchSlot() =>
        Volatile.Write(ref _decisionCallInFlight, 0);

    /// <summary>
    /// Launches the background remote decision-model HTTP query for a dispatch slot already reserved
    /// via <see cref="TryReserveDecisionDispatch"/>.
    /// </summary>
    public void LaunchReservedAsyncDecisionCall(
        AsyncDecisionDispatchPlan plan,
        Func<int, int, int, JuliusModelAnswer, CancellationToken, Task> applyBackfillAsync,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(applyBackfillAsync);

        string? capturedOwnerSid = _ownerSid;
        _ = Task.Run(
            async () =>
            {
                try
                {
                    JuliusModelAnswer? answer = await _modelVaultStore
                        .ExecuteWithOwnerDecisionProfileAsync<JuliusModelAnswer?>(
                            capturedOwnerSid,
                            async (profile, prefs, ct) =>
                            {
                                if (profile is null)
                                {
                                    return null;
                                }

                                return await _protocolClients
                                    .QueryDecisionAsync(
                                        profile,
                                        plan.ZeroGuestStringPrompt,
                                        prefs.ModelProxyUrl,
                                        prefs.AllowPrivateLanProxy,
                                        ct)
                                    .ConfigureAwait(false);
                            },
                            cancellationToken)
                        .ConfigureAwait(false);

                    if (answer is not null && !cancellationToken.IsCancellationRequested)
                    {
                        await applyBackfillAsync(
                            plan.BootSeq,
                            plan.TargetSliceIndex,
                            plan.PreviousScoreBeforeTarget,
                            answer,
                            cancellationToken).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    // Expected during stop or shutdown.
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    string safeReason = DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message, maxLength: 240);
                    LogAsyncDecisionModelFailed(_logger, _sandboxId, plan.TargetSliceIndex, safeReason);
                }
                finally
                {
                    Volatile.Write(ref _decisionCallInFlight, 0);
                }
            },
            CancellationToken.None);
    }

    /// <summary>
    /// Executes a bounded (10-second timeout) remote decision-model query for a reserved final
    /// evaluation plan before final report generation.
    /// </summary>
    public async Task<JuliusModelAnswer?> QueryReservedFinalDecisionAsync(
        AsyncDecisionDispatchPlan plan,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(plan);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(s_finalDecisionTimeout);

        try
        {
            return await _modelVaultStore
                .ExecuteWithOwnerDecisionProfileAsync<JuliusModelAnswer?>(
                    _ownerSid,
                    async (profile, prefs, ct) =>
                    {
                        if (profile is null)
                        {
                            return null;
                        }

                        return await _protocolClients
                            .QueryDecisionAsync(
                                profile,
                                plan.ZeroGuestStringPrompt,
                                prefs.ModelProxyUrl,
                                prefs.AllowPrivateLanProxy,
                                ct)
                            .ConfigureAwait(false);
                    },
                    timeoutCts.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return null;
        }
        catch (OperationCanceledException)
        {
            LogAsyncDecisionModelFailed(_logger, _sandboxId, plan.TargetSliceIndex, "Final decision model query timed out after 10s.");
            return null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            string safeReason = DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message, maxLength: 240);
            LogAsyncDecisionModelFailed(_logger, _sandboxId, plan.TargetSliceIndex, safeReason);
            return null;
        }
    }

    /// <summary>
    /// Applies an asynchronous remote decision-model answer onto slice <paramref name="targetSliceIndex"/>
    /// and all trailing unqueried slices in memory and returns the atomic <see cref="JuliusBackfillResult"/>
    /// ready for <see cref="SandboxTelemetryDatabase.ApplyAsyncModelBackfill(int, JuliusBackfillResult)"/>.
    /// Rejects stale pre-finalization backfills after <see cref="IsFinalized"/> is set.
    /// Must be invoked under the per-sandbox ingestion lock.
    /// </summary>
    public JuliusBackfillResult? ApplyAsyncDecisionBackfill(
        int bootSeq,
        int targetSliceIndex,
        int previousScoreBeforeTarget,
        JuliusModelAnswer modelAnswer,
        bool isFinalEvaluationBackfill = false,
        int? preTargetLowestSafetyScore = null,
        double? preTargetLowestElapsedSec = null)
    {
        ArgumentNullException.ThrowIfNull(modelAnswer);

        if (bootSeq != _bootSeq || (_finalized && !isFinalEvaluationBackfill))
        {
            return null;
        }

        var trailing = new List<JuliusBackfillSliceRecord>();
        for (int i = 0; i < _backfillHistory.Count; i++)
        {
            if (_backfillHistory[i].SliceIndex >= targetSliceIndex)
            {
                trailing.Add(_backfillHistory[i]);
            }
        }

        if (trailing.Count == 0)
        {
            return null;
        }

        int? effectivePreLowest = preTargetLowestSafetyScore;
        double? effectivePreLowestElapsed = preTargetLowestElapsedSec;
        if (!effectivePreLowest.HasValue)
        {
            if (targetSliceIndex <= 0)
            {
                effectivePreLowest = 100;
                effectivePreLowestElapsed = 0.0;
            }
            else if (_backfillHistory.Count > 0 && _backfillHistory[0].SliceIndex == 0)
            {
                int minScore = 100;
                double minElapsed = 0.0;
                for (int i = 0; i < _backfillHistory.Count; i++)
                {
                    JuliusBackfillSliceRecord rec = _backfillHistory[i];
                    if (rec.SliceIndex >= targetSliceIndex)
                    {
                        break;
                    }

                    if (rec.OriginalSlice.SafetyScore < minScore)
                    {
                        minScore = rec.OriginalSlice.SafetyScore;
                        minElapsed = rec.OriginalSlice.ActiveElapsedSec;
                    }
                }

                effectivePreLowest = minScore;
                effectivePreLowestElapsed = minElapsed;
            }
        }

        JuliusBackfillResult backfill = JuliusScoringEngine.ApplyAsyncModelBackfill(
            _juliusState,
            targetSliceIndex,
            modelAnswer,
            trailing,
            previousScoreBeforeTarget,
            effectivePreLowest,
            effectivePreLowestElapsed);

        _juliusState = backfill.UpdatedState;

        // Update cached slice snapshots so any subsequent backfill sees updated scores.
        var updatedByIndex = new Dictionary<int, DetectionSliceDto>(backfill.UpdatedSlices.Count);
        for (int i = 0; i < backfill.UpdatedSlices.Count; i++)
        {
            updatedByIndex[backfill.UpdatedSlices[i].SliceIndex] = backfill.UpdatedSlices[i];
        }

        for (int i = 0; i < _backfillHistory.Count; i++)
        {
            JuliusBackfillSliceRecord rec = _backfillHistory[i];
            if (updatedByIndex.TryGetValue(rec.SliceIndex, out DetectionSliceDto? updated))
            {
                _backfillHistory[i] = rec with { OriginalSlice = updated };
            }
        }

        return backfill;
    }

    public async Task<(bool Accepted, string? ErrorCode, string? ErrorMessage, DetectionReportDto? Report)> GenerateReportAsync(
        Func<(DetectionAnalysisResponse Analysis, TelemetrySummaryResponse Summary, TelemetrySandboxOverviewItem Overview, string? DbOwnerSid)?> readSnapshot,
        Func<DetectionReportDto, long?> saveReport,
        DetectionReportKind reportKind,
        string? languageCode,
        string? modelProfileIdOverride,
        bool enforceInterimCooldown,
        CancellationToken cancellationToken,
        IReadOnlyList<string>? mappedHostPathPrefixes = null)
    {
        ArgumentNullException.ThrowIfNull(readSnapshot);
        ArgumentNullException.ThrowIfNull(saveReport);

        if (Interlocked.CompareExchange(ref _reportGenerationInFlight, 1, 0) != 0)
        {
            return (
                false,
                IpcErrorCodes.Conflict,
                "Report generation is already in progress for this sandbox.",
                null);
        }

        try
        {
            if (enforceInterimCooldown && reportKind == DetectionReportKind.InterimSnapshot)
            {
                int remaining = GetInterimCooldownRemainingSeconds();
                if (remaining > 0)
                {
                    return (
                        false,
                        IpcErrorCodes.Conflict,
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"Interim report cooldown active. Try again in {remaining} seconds."),
                        null);
                }
            }

            string effectiveLanguage = string.IsNullOrWhiteSpace(languageCode)
                ? SandvisorLocalizer.EffectiveLanguage
                : languageCode.Trim();

            // Phase 1: short read-only snapshot from SQLite (releases DB lease before any HTTP I/O).
            (DetectionAnalysisResponse Analysis, TelemetrySummaryResponse Summary, TelemetrySandboxOverviewItem Overview, string? DbOwnerSid)? snapshot =
                readSnapshot();
            if (!snapshot.HasValue)
            {
                return (
                    false,
                    IpcErrorCodes.PreconditionFailed,
                    "No telemetry data has been recorded for this sandbox yet.",
                    null);
            }

            DetectionAnalysisResponse analysis = snapshot.Value.Analysis;
            TelemetrySummaryResponse summary = snapshot.Value.Summary;
            TelemetrySandboxOverviewItem overview = snapshot.Value.Overview;

            int finalScore = analysis.CurrentSafetyScore ?? 100;
            int lowestScore = analysis.LowestSafetyScore ?? finalScore;
            DetectionVerdict verdict = analysis.HasData
                ? analysis.Verdict
                : JuliusScoringEngine.ClassifyVerdict(finalScore);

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

            List<NeroProcessHighlight> processHighlights = BuildProcessHighlights(summary.GraphProcesses, analysis.Findings, analysis.BootSeq);
            List<NeroArtifactHighlight> artifactHighlights = BuildArtifactHighlights(summary.GraphFiles);
            List<NeroNetworkHighlight> networkHighlights = BuildNetworkHighlights(summary.GraphNetwork);

            // Phase 2: Resolve credentials EXCLUSIVELY from sandbox.OwnerSid's vault and execute LLM I/O
            // with zero SQLite locks or DB leases held.
            string? effectiveOwnerSid = !string.IsNullOrWhiteSpace(_ownerSid) ? _ownerSid : snapshot.Value.DbOwnerSid;
            NeroReportOutput output = await _modelVaultStore
                .ExecuteWithOwnerAnalysisProfileAsync(
                    effectiveOwnerSid,
                    modelProfileIdOverride,
                    (analysisProfile, prefs, ct) =>
                    {
                        var neroInput = new NeroReportInput(
                            SandboxId: _sandboxId,
                            SandboxName: _sandboxName,
                            BootSeq: analysis.BootSeq,
                            ReportKind: reportKind,
                            LanguageCode: effectiveLanguage,
                            StrictRedaction: prefs.StrictRedaction,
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
                            ProcessHighlights: processHighlights,
                            ArtifactHighlights: artifactHighlights,
                            NetworkHighlights: networkHighlights,
                            RecentSlices: analysis.Slices,
                            MappedHostPathPrefixes: mappedHostPathPrefixes);

                        return _neroReportEngine.GenerateReportAsync(
                            neroInput,
                            analysisProfile,
                            prefs.ModelProxyUrl,
                            prefs.AllowPrivateLanProxy,
                            ct);
                    },
                    cancellationToken)
                .ConfigureAwait(false);

            DateTimeOffset generatedUtc = DateTimeOffset.UtcNow;
            var draftReport = new DetectionReportDto(
                ReportId: 0,
                BootSeq: analysis.BootSeq,
                GeneratedUtc: generatedUtc,
                ReportKind: reportKind,
                IsInterim: reportKind == DetectionReportKind.InterimSnapshot,
                IsStaleAfterOfflineScan: false,
                ModelProfileId: output.ModelProfileId,
                ModelDisplayName: output.ModelDisplayName,
                IsDeterministicFallback: output.IsDeterministicFallback,
                FallbackReason: output.FallbackReason,
                FinalSafetyScore: output.FinalSafetyScore,
                LowestSafetyScore: output.LowestSafetyScore,
                Verdict: output.Verdict,
                Kpi: kpi,
                ExecutiveSummary: output.ExecutiveSummary,
                Sections: output.Sections,
                SummaryParagraphs: output.SummaryParagraphs,
                CitedFindingIds: output.CitedFindingIds,
                RecommendedActions: output.RecommendedActions);

            // Phase 3: short atomic write back to SQLite (skips cleanly if sandbox DB was deleted mid-call).
            long? savedId = saveReport(draftReport);
            if (!savedId.HasValue)
            {
                return (
                    false,
                    IpcErrorCodes.NotFound,
                    "Sandbox telemetry database is no longer available.",
                    null);
            }

            DetectionReportDto persistedReport = draftReport with { ReportId = savedId.Value };

            if (reportKind == DetectionReportKind.InterimSnapshot)
            {
                Volatile.Write(ref _lastInterimReportTimestampUtcTicks, generatedUtc.UtcTicks);
            }

            return (true, null, null, persistedReport);
        }
        finally
        {
            Volatile.Write(ref _reportGenerationInFlight, 0);
        }
    }

    private DetectionBatchOutput EvaluateAdaptedEventsCore(
        List<OpenEvent> events,
        EventCategoryMask preBatchGaps,
        List<HookCoincidenceSignal>? coincidences,
        DateTimeOffset batchTimestampUtc,
        bool forceFlushSlice,
        bool isFinalEvaluation,
        List<DirectHostSignalCandidate>? directHostCandidates = null,
        List<SignatureAnomalyDescriptor>? signatureAnomalies = null)
    {
        AstaBatchEvaluationResult evalResult = _evaluator.EvaluateBatch(events, preBatchGaps);

        var updatedFindingsById = new Dictionary<string, DetectionFindingDto>(StringComparer.Ordinal);
        var dirtyRollupKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var matchedHostSignalRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool anyHostSignalMatched = false;

        // 1. Convert Asta OpenMatches -> DetectionFindingDto + JuliusFindingInput + ProcessSignalRollup.
        for (int i = 0; i < evalResult.Matches.Count; i++)
        {
            OpenMatch match = evalResult.Matches[i];
            if (string.Equals(match.Hit.Event, "host.signal", StringComparison.Ordinal))
            {
                anyHostSignalMatched = true;
                matchedHostSignalRuleIds.Add(match.RuleId);
            }

            IReadOnlyList<ulong>? multiKeys = match.Hit.GraphProcessStartKeys ?? match.Hit.ActivityProcessStartKeys;
            ProcessTreeResolution tree = _adapter.ResolveTreeGroup(
                match.ProcessId,
                processStartKey: 0,
                match.TrustLevel,
                multiKeys);

            CoreAstaRuleLayer coreLayer = MapLayer(match.Layer);
            TelemetryTrustLevel trustLevel = coreLayer == CoreAstaRuleLayer.Custom
                ? TelemetryTrustLevel.GuestReported
                : (match.TrustLevel == EventTrustLevel.HostVerified
                    ? TelemetryTrustLevel.HostVerified
                    : TelemetryTrustLevel.GuestReported);
            TelemetrySignalSeverity severity = MapMatchSeverity(match, trustLevel);

            string findingId = BuildFindingId(_bootSeq, coreLayer, match.GroupKey, tree.ExecutionTreeGroup);
            DetectionFindingDto dto = MergeFinding(
                findingId,
                coreLayer,
                match.RuleId,
                match.GroupKey,
                tree.ExecutionTreeGroup,
                severity,
                trustLevel,
                match.Hit.Title,
                match.Hit.Description,
                match.CatalogEntry.AttackIds,
                match.TimestampUtc,
                tree.LeadActor,
                match.ProcessId,
                match.CatalogEntry.IsStrong);
            updatedFindingsById[dto.FindingId] = dto;

            JuliusFindingInput juliusFinding = BuildJuliusFindingInputFromMatch(
                match,
                coreLayer,
                severity,
                trustLevel,
                tree);
            double? dampingMultiplier = EvaluatePostMatchTrustDamping(
                match,
                coreLayer,
                severity,
                trustLevel,
                tree,
                juliusFinding);
            if (dampingMultiplier.HasValue)
            {
                juliusFinding = juliusFinding with { TrustDampingMultiplier = dampingMultiplier };
            }

            _pendingSliceFindings.Add(juliusFinding);
            _sessionJuliusFindings[findingId] = juliusFinding with { Occurrences = dto.Occurrences };

            TrackBenignFeatures(match.CatalogEntry);

            if (severity is TelemetrySignalSeverity.High or TelemetrySignalSeverity.Critical
                || match.CatalogEntry.HardCeilingCap < RuleCatalogMetadata.NoHardCeiling)
            {
                _pendingHasHighSeverityHit = true;
            }

            if (tree.InstanceKey is not null && severity >= TelemetrySignalSeverity.Low)
            {
                RecordProcessRollup(tree.InstanceKey, severity, match.GroupKey, dirtyRollupKeys);
            }
        }

        // 2. Include 500ms cross-batch HookCoincidence signals.
        if (coincidences is { Count: > 0 })
        {
            for (int i = 0; i < coincidences.Count; i++)
            {
                HookCoincidenceSignal sig = coincidences[i];
                _ = RuleCatalogMetadata.TryGet(sig.RuleId, out RuleCatalogEntry? catalogEntry);
                string findingId = BuildFindingId(_bootSeq, CoreAstaRuleLayer.ApiHook, sig.GroupKey, sig.ExecutionTreeGroup);
                IReadOnlyList<string> effectiveAttckIds = catalogEntry is { AttackIds.Count: > 0 }
                    ? catalogEntry.AttackIds
                    : sig.AttckIds;
                bool effectiveIsStrong = catalogEntry?.IsStrong ?? sig.IsStrong;
                DetectionFindingDto dto = MergeFinding(
                    findingId,
                    CoreAstaRuleLayer.ApiHook,
                    sig.RuleId,
                    sig.GroupKey,
                    sig.ExecutionTreeGroup,
                    sig.Severity,
                    TelemetryTrustLevel.GuestReported,
                    sig.Title,
                    sig.Detail,
                    effectiveAttckIds,
                    sig.TimestampUtc,
                    sig.LeadActor,
                    sig.ProcessId,
                    effectiveIsStrong);
                updatedFindingsById[dto.FindingId] = dto;

                JuliusFindingInput juliusInput = BuildJuliusFindingInputFromCatalog(
                    ruleId: sig.RuleId,
                    groupKey: sig.GroupKey,
                    executionTreeGroup: sig.ExecutionTreeGroup,
                    coreLayer: CoreAstaRuleLayer.ApiHook,
                    severity: sig.Severity,
                    trustLevel: TelemetryTrustLevel.GuestReported,
                    occurrences: 1,
                    isCrossProcess: false,
                    title: sig.Title,
                    entry: catalogEntry,
                    fallbackAttckIds: sig.AttckIds,
                    fallbackMaliciousAxes: sig.MaliciousAxes,
                    fallbackIsStrong: sig.IsStrong,
                    fallbackCeiling30: false);
                _pendingSliceFindings.Add(juliusInput);
                _sessionJuliusFindings[findingId] = juliusInput with { Occurrences = dto.Occurrences };
                _pendingHasHighSeverityHit = true;

                ProcessTreeResolution tree = _adapter.ResolveTreeGroup(sig.ProcessId, sig.ProcessStartKey, EventTrustLevel.GuestReported);
                if (tree.InstanceKey is not null)
                {
                    RecordProcessRollup(tree.InstanceKey, sig.Severity, sig.GroupKey, dirtyRollupKeys);
                }
            }
        }

        // 3. Emit direct HostVerified fallback findings ONLY when no Asta host.signal rule matched that signal.
        if (directHostCandidates is { Count: > 0 })
        {
            for (int i = 0; i < directHostCandidates.Count; i++)
            {
                DirectHostSignalCandidate candidate = directHostCandidates[i];
                if (IsHostSignalCoveredByAstaMatches(
                    candidate.MappedSignalCode,
                    matchedHostSignalRuleIds,
                    anyHostSignalMatched,
                    directHostCandidates.Count))
                {
                    continue;
                }

                DetectionFindingDto direct = candidate.FallbackFinding;
                DetectionFindingDto merged = MergeFinding(
                    direct.FindingId,
                    direct.Layer,
                    direct.RuleId,
                    direct.GroupKey,
                    direct.ExecutionTreeGroup,
                    direct.Severity,
                    TelemetryTrustLevel.HostVerified,
                    direct.Title,
                    direct.Detail,
                    direct.AttckIds,
                    direct.LastUtc,
                    direct.LeadActor,
                    direct.LeadPid,
                    direct.IsStrong);
                updatedFindingsById[merged.FindingId] = merged;

                var juliusInput = new JuliusFindingInput(
                    RuleId: direct.RuleId,
                    GroupKey: direct.GroupKey,
                    ExecutionTreeGroup: direct.ExecutionTreeGroup,
                    Layer: direct.Layer,
                    Severity: direct.Severity,
                    TrustLevel: TelemetryTrustLevel.HostVerified,
                    Occurrences: 1,
                    IsStrong: true,
                    IsIrreversibleCeiling30: string.Equals(candidate.Signal.Category, "Tamper", StringComparison.OrdinalIgnoreCase),
                    Title: direct.Title);
                _pendingSliceFindings.Add(juliusInput);
                _sessionJuliusFindings[merged.FindingId] = juliusInput with { Occurrences = merged.Occurrences };
            }
        }

        // 3b. Emit high-confidence T1553.002 findings from Host Authenticode / live TOCTOU verification.
        AppendSignatureAnomalyFindings(signatureAnomalies, batchTimestampUtc, updatedFindingsById, dirtyRollupKeys);

        List<DetectionFindingDto> updatedFindings = updatedFindingsById.Count > 0
            ? [.. updatedFindingsById.Values]
            : [];

        // 4. Track genuine coverage gaps / capacity evictions / budget shedding (for Julius anti-evasion & report metadata).
        if (evalResult.AnyPartial || evalResult.BudgetShed)
        {
            _pendingIsPartial = true;
            if (evalResult.AnyHighPriorityPartial)
            {
                _pendingIsCriticalPartial = true;
            }

            if (string.IsNullOrWhiteSpace(_pendingGapReason))
            {
                EventCategoryMask criticalPreGap = preBatchGaps & ~EventCategoryMask.FileRead;
                if (evalResult.BudgetShed)
                {
                    _pendingGapReason = $"Rule evaluation budget shed at lane {evalResult.FirstShedLane}.";
                }
                else if (criticalPreGap != EventCategoryMask.None)
                {
                    _pendingGapReason = $"Critical telemetry drop observed ({criticalPreGap}).";
                }
                else
                {
                    _pendingGapReason = "Rule evaluation capacity limit reached during capture.";
                }
            }
        }

        bool hasActivityInBatch = events.Count > 0 || updatedFindings.Count > 0 || isFinalEvaluation;
        if (hasActivityInBatch)
        {
            _pendingSliceStartUtc ??= batchTimestampUtc;
            if (!_pendingSliceEndUtc.HasValue || batchTimestampUtc > _pendingSliceEndUtc.Value)
            {
                _pendingSliceEndUtc = batchTimestampUtc;
            }
        }

        // 5. Collect incremental dirty Asta process markers across pack sessions.
        IReadOnlyList<OpenRuleSession.StartMarker> dirtyMarkers = CollectAndClearDirtyMarkers(_evaluator);

        // 6. Track elapsed active time strictly via host monotonic clock (decoupled from untrusted
        //    guest event timestamps to prevent clock-rollback attacks and Warm Standby/.vmrs clock skew).
        long nowMonoTimestamp = _timestampProvider();
        double activeDeltaSinceLastSlice = 0.0;
        if (_lastActiveSliceTimestamp.HasValue)
        {
            double rawDelta = Stopwatch.GetElapsedTime(_lastActiveSliceTimestamp.Value, nowMonoTimestamp).TotalSeconds;
            if (double.IsFinite(rawDelta))
            {
                activeDeltaSinceLastSlice = Math.Clamp(rawDelta, 0.0, MaxActiveStepPerBatchSeconds);
            }
        }
        else if (hasActivityInBatch)
        {
            _lastActiveSliceTimestamp = nowMonoTimestamp;
        }

        bool hasPendingWork = _pendingSliceFindings.Count > 0
            || _pendingProcessCount > 0
            || _pendingFileMutationCount > 0
            || _pendingRegistryPersistenceCount > 0
            || _pendingNetworkExternalCount > 0
            || _pendingBlockedNetworkCount > 0
            || _pendingApiSuspiciousCount > 0
            || _pendingSignalHighCriticalCount > 0
            || _pendingHasHostVerifiedTamper
            || isFinalEvaluation;

        bool shouldFlushSlice = hasPendingWork
            && (forceFlushSlice
                || isFinalEvaluation
                || anyHostSignalMatched
                || (_pendingHasHighSeverityHit && (_nextSliceIndex == 0 || activeDeltaSinceLastSlice >= HighSeveritySliceThrottleSeconds))
                || activeDeltaSinceLastSlice >= RegularSliceWindowSeconds);

        DetectionSliceDto? emittedSlice = null;
        JuliusStateSnapshot? updatedState = null;
        AsyncDecisionDispatchPlan? asyncPlan = null;

        if (shouldFlushSlice)
        {
            int sliceIndex = _nextSliceIndex++;
            int prevScore = _juliusState.LastSafetyScore;
            bool prevHasUsedFirstCriticalBypass = _juliusState.HasUsedFirstCriticalBypass;
            DateTimeOffset sliceStart = _pendingSliceStartUtc ?? batchTimestampUtc;
            DateTimeOffset sliceEnd = _pendingSliceEndUtc ?? batchTimestampUtc;
            if (sliceEnd < sliceStart)
            {
                sliceEnd = sliceStart;
            }

            var sliceInput = new JuliusSliceInput(
                SliceIndex: sliceIndex,
                StartUtc: sliceStart,
                EndUtc: sliceEnd,
                ActiveDeltaSeconds: activeDeltaSinceLastSlice,
                IsActiveSlice: events.Count > 0 || _pendingSliceFindings.Count > 0,
                IsCriticalPartial: _pendingIsCriticalPartial,
                IsPartial: _pendingIsPartial,
                GapReason: _pendingGapReason,
                Findings: [.. _pendingSliceFindings],
                CumulativeBenignFeatureCount: _observedBenignFeatures.Count,
                ProcessCount: _pendingProcessCount,
                FileMutationCount: _pendingFileMutationCount,
                RegistryPersistenceCount: _pendingRegistryPersistenceCount,
                NetworkExternalCount: _pendingNetworkExternalCount,
                BlockedNetworkCount: _pendingBlockedNetworkCount,
                ApiSuspiciousCount: _pendingApiSuspiciousCount,
                SignalHighCriticalCount: _pendingSignalHighCriticalCount,
                HasHostVerifiedTamper: _pendingHasHostVerifiedTamper,
                IsFinalEvaluation: isFinalEvaluation,
                ProcessContexts: BuildJuliusProcessContexts());

            double? prevLastDecisionRequestElapsedSec = _juliusState.LastDecisionRequestElapsedSec;

            JuliusDecisionResult decision = JuliusScoringEngine.EvaluateSlice(
                _juliusState,
                sliceInput,
                modelAnswer: null,
                decisionCallBudget: JuliusScoringEngine.DefaultDecisionCallBudget);

            JuliusStateSnapshot finalState = decision.State;
            DetectionSliceDto finalSlice = decision.Slice;
            bool triggeredFirstCriticalBypass = finalState.HasUsedFirstCriticalBypass && !prevHasUsedFirstCriticalBypass;

            // Defer advancing LastDecisionRequestElapsedSec and HasUsedFirstCriticalBypass until
            // TryReserveDecisionDispatch confirms an active remote profile and free dispatch slot.
            if (decision.ShouldInvokeDecisionModel)
            {
                finalState = finalState with
                {
                    LastDecisionRequestElapsedSec = prevLastDecisionRequestElapsedSec,
                    HasUsedFirstCriticalBypass = prevHasUsedFirstCriticalBypass,
                };
            }

            if (isFinalEvaluation)
            {
                _finalized = true;
                int lockedFinalScore = JuliusScoringEngine.ComputeFinalSessionScore(finalState);
                if (lockedFinalScore != finalSlice.SafetyScore)
                {
                    finalSlice = finalSlice with
                    {
                        SafetyScore = lockedFinalScore,
                        SafetyDelta = lockedFinalScore - prevScore,
                    };
                    finalState = finalState with { LastSafetyScore = lockedFinalScore };
                }
            }

            _juliusState = finalState;
            emittedSlice = finalSlice;
            updatedState = finalState;
            _lastActiveSliceTimestamp = nowMonoTimestamp;

            // Record bounded backfill metadata for async remote decision-model resolution.
            bool hadAnyAstaSusp = (finalState.PersistRisk + finalState.BurstRisk) > 0.0001
                || finalState.HasSpecificOrApiOrHostSuspiciousHit;
            _backfillHistory.Add(new JuliusBackfillSliceRecord(
                SliceIndex: sliceIndex,
                DeterministicScore: decision.DeterministicScore,
                HardCeiling: finalState.HardCeiling,
                IsCriticalPartial: _pendingIsCriticalPartial,
                HadAnyAstaSuspicious: hadAnyAstaSusp,
                HadSpecificApiOrHostSuspicious: finalState.HasSpecificOrApiOrHostSuspiciousHit,
                OriginalSlice: finalSlice,
                IsFinalEvaluation: isFinalEvaluation,
                ActivePrimaryMaliciousAxes: JuliusScoringEngine.CountActivePrimaryMaliciousAxes(finalState.PrimaryMaliciousAxisRisk)));
            if (_backfillHistory.Count > MaxRetainedBackfillSlices)
            {
                _backfillHistory.RemoveRange(0, _backfillHistory.Count - MaxRetainedBackfillSlices);
            }

            if (decision.ShouldInvokeDecisionModel && !string.IsNullOrWhiteSpace(decision.ModelTriggerReason))
            {
                string prompt = JuliusScoringEngine.BuildZeroGuestStringDecisionInput(
                    finalState,
                    sliceInput,
                    [.. _sessionJuliusFindings.Values]);
                asyncPlan = new AsyncDecisionDispatchPlan(
                    BootSeq: _bootSeq,
                    TargetSliceIndex: sliceIndex,
                    PreviousScoreBeforeTarget: prevScore,
                    ZeroGuestStringPrompt: prompt,
                    TriggerReason: decision.ModelTriggerReason,
                    IsFinalEvaluation: isFinalEvaluation,
                    TriggeredFirstCriticalBypass: triggeredFirstCriticalBypass);
            }

            _adapter.ResetSliceCoincidenceBudget();
            ResetPendingSliceAccumulators();
        }
        else if (isFinalEvaluation)
        {
            _finalized = true;
        }

        // 7. Build dirty process rollup updates.
        var rollupRecords = new List<ProcessSignalRollupRecord>(dirtyRollupKeys.Count);
        foreach (string key in dirtyRollupKeys)
        {
            if (_processRollups.TryGetValue(key, out ProcessRollupAccumulator? acc))
            {
                rollupRecords.Add(new ProcessSignalRollupRecord(
                    InstanceKey: key,
                    MaxSeverity: acc.MaxSeverity,
                    TotalCount: acc.TotalCount,
                    TopBadges: [.. acc.TopBadges]));
            }
        }

        return new DetectionBatchOutput(
            BootSeq: _bootSeq,
            DirtyProcessMarkers: dirtyMarkers,
            Findings: updatedFindings,
            Slice: emittedSlice,
            UpdatedState: updatedState,
            ProcessRollups: rollupRecords,
            HasCoverageGap: _pendingIsPartial || evalResult.AnyPartial || evalResult.BudgetShed,
            CoverageGapReason: _pendingGapReason,
            AsyncDecisionPlan: asyncPlan);
    }

    private void UpdatePendingCountersFromGuestBatch(GuestTelemetryBatch batch)
    {
        if (batch.Processes is { Count: > 0 })
        {
            _pendingProcessCount += batch.Processes.Count;
        }

        if (batch.Files is { Count: > 0 } files)
        {
            for (int i = 0; i < files.Count; i++)
            {
                if (!string.Equals(files[i].Action, "Read", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(files[i].Action, "Closed", StringComparison.OrdinalIgnoreCase))
                {
                    _pendingFileMutationCount++;
                }
            }
        }

        if (batch.Registry is { Count: > 0 } reg)
        {
            for (int i = 0; i < reg.Count; i++)
            {
                if (reg[i].IsPersistence)
                {
                    _pendingRegistryPersistenceCount++;
                }
            }
        }

        if (batch.Network is { Count: > 0 } net)
        {
            for (int i = 0; i < net.Count; i++)
            {
                if (net[i].IsBlocked)
                {
                    _pendingBlockedNetworkCount++;
                }
                else
                {
                    _pendingNetworkExternalCount++;
                }
            }
        }

        if (batch.ApiEvents is { Count: > 0 } apis)
        {
            for (int i = 0; i < apis.Count; i++)
            {
                if (apis[i].CallerTrustTier >= 2u || apis[i].Flags != 0u)
                {
                    _pendingApiSuspiciousCount++;
                }
            }
        }

        if (batch.SecuritySignals is { Count: > 0 } signals)
        {
            for (int i = 0; i < signals.Count; i++)
            {
                if (signals[i].Severity >= TelemetrySignalSeverity.High)
                {
                    _pendingSignalHighCriticalCount++;
                }
            }
        }
    }

    private DetectionFindingDto MergeFinding(
        string findingId,
        CoreAstaRuleLayer layer,
        string ruleId,
        string groupKey,
        string executionTreeGroup,
        TelemetrySignalSeverity severity,
        TelemetryTrustLevel trustLevel,
        string title,
        string? detail,
        IReadOnlyList<string> attckIds,
        DateTimeOffset timestampUtc,
        string? leadActor,
        int leadPid,
        bool isStrong)
    {
        DateTimeOffset normalizedTs = timestampUtc == default ? DateTimeOffset.UtcNow : timestampUtc.ToUniversalTime();
        if (_sessionFindings.TryGetValue(findingId, out DetectionFindingDto? existing))
        {
            bool promotePresentation = severity >= existing.Severity;
            DetectionFindingDto updated = existing with
            {
                RuleId = promotePresentation ? ruleId : existing.RuleId,
                Severity = severity > existing.Severity ? severity : existing.Severity,
                TrustLevel = trustLevel < existing.TrustLevel ? trustLevel : existing.TrustLevel,
                Title = promotePresentation && !string.IsNullOrWhiteSpace(title) ? title : existing.Title,
                Detail = promotePresentation && !string.IsNullOrWhiteSpace(detail) ? detail : existing.Detail,
                AttckIds = UnionAttckIds(existing.AttckIds, attckIds),
                Occurrences = checked(existing.Occurrences + 1),
                FirstUtc = normalizedTs < existing.FirstUtc ? normalizedTs : existing.FirstUtc,
                LastUtc = normalizedTs > existing.LastUtc ? normalizedTs : existing.LastUtc,
                LeadActor = !string.IsNullOrWhiteSpace(leadActor) ? leadActor : existing.LeadActor,
                LeadPid = leadPid > 0 ? leadPid : existing.LeadPid,
                IsStrong = existing.IsStrong || isStrong,
            };
            _sessionFindings[findingId] = updated;
            return updated;
        }

        var created = new DetectionFindingDto(
            FindingId: findingId,
            BootSeq: _bootSeq,
            Layer: layer,
            RuleId: ruleId,
            GroupKey: groupKey,
            ExecutionTreeGroup: executionTreeGroup,
            Severity: severity,
            TrustLevel: trustLevel,
            Title: title,
            Detail: detail,
            AttckIds: attckIds,
            Occurrences: 1,
            FirstUtc: normalizedTs,
            LastUtc: normalizedTs,
            LeadActor: leadActor,
            LeadPid: Math.Max(0, leadPid),
            IsStrong: isStrong);
        _sessionFindings[findingId] = created;
        return created;
    }

    private static bool IsHostSignalCoveredByAstaMatches(
        string mappedSignalCode,
        HashSet<string> matchedHostSignalRuleIds,
        bool anyHostSignalMatched,
        int candidateCount)
    {
        if (!anyHostSignalMatched || matchedHostSignalRuleIds.Count == 0)
        {
            return false;
        }

        string? expectedRuleId = mappedSignalCode switch
        {
            "HostNetworkMismatch" or "VpnTrafficMismatch" or "UnreportedGuestConnection" =>
                "Specific.HostVerified.NetworkMismatch",
            "GuestAgentDiskTampered" or "GuestAgentBinaryModified" or "HookDllTampered" =>
                "Specific.HostVerified.AgentBinaryTampered",
            "DnsTunnelingBlocked" or "HostNetworkMismatchTampering" or "HostWfpBlockedExfil"
                or "WfpBlockedExfilAttempt" or "WfpIsolationBreachAttempt" =>
                "Specific.HostVerified.WfpIsolationBypassAttempt",
            "HostUnmappedPeDetected" or "PeMemoryUnmapperMaliciousPayload" or "ReflectivePeExtracted" =>
                "Specific.HostVerified.UnmappedPeMemoryPayload",
            _ => null,
        };

        if (expectedRuleId is not null)
        {
            return matchedHostSignalRuleIds.Contains(expectedRuleId);
        }

        return candidateCount == 1 && anyHostSignalMatched;
    }

    private DetectionFindingDto BuildDirectHostSignalFinding(TelemetrySecuritySignal signal)
    {
        string groupKey = "HostAudit." + (string.IsNullOrWhiteSpace(signal.SignalCode) ? "Tamper" : signal.SignalCode.Trim());
        string findingId = BuildFindingId(_bootSeq, CoreAstaRuleLayer.Specific, groupKey, DetectionEventAdapter.HostAuditGroup);
        DateTimeOffset ts = signal.TimestampUtc == default ? DateTimeOffset.UtcNow : signal.TimestampUtc.ToUniversalTime();
        return new DetectionFindingDto(
            FindingId: findingId,
            BootSeq: _bootSeq,
            Layer: CoreAstaRuleLayer.Specific,
            RuleId: groupKey,
            GroupKey: groupKey,
            ExecutionTreeGroup: DetectionEventAdapter.HostAuditGroup,
            Severity: signal.Severity,
            TrustLevel: TelemetryTrustLevel.HostVerified,
            Title: string.IsNullOrWhiteSpace(signal.Summary) ? groupKey : signal.Summary,
            Detail: signal.Detail,
            AttckIds: [],
            Occurrences: 1,
            FirstUtc: ts,
            LastUtc: ts,
            LeadActor: null,
            LeadPid: 0,
            IsStrong: true);
    }

    private void TrackBenignFeatures(RuleCatalogEntry entry)
    {
        for (int i = 0; i < entry.Contributions.Count; i++)
        {
            RuleAxisContribution c = entry.Contributions[i];
            if (RuleCatalogMetadata.IsBenignAxis(c.Axis) && !string.IsNullOrWhiteSpace(c.FeatureId))
            {
                _observedBenignFeatures.Add(c.FeatureId);
            }
        }
    }

    private void RecordProcessRollup(
        string instanceKey,
        TelemetrySignalSeverity severity,
        string badge,
        HashSet<string> dirtyKeys)
    {
        if (!_processRollups.TryGetValue(instanceKey, out ProcessRollupAccumulator? acc))
        {
            acc = new ProcessRollupAccumulator();
            _processRollups[instanceKey] = acc;
        }

        if (severity > acc.MaxSeverity)
        {
            acc.MaxSeverity = severity;
        }

        acc.TotalCount++;
        if (acc.TopBadges.Count < 4
            && !string.IsNullOrWhiteSpace(badge)
            && !acc.TopBadges.Contains(badge, StringComparer.OrdinalIgnoreCase))
        {
            acc.TopBadges.Add(badge);
        }

        dirtyKeys.Add(instanceKey);
    }

    private void ResetPendingSliceAccumulators()
    {
        _pendingSliceFindings.Clear();
        _pendingSliceStartUtc = null;
        _pendingSliceEndUtc = null;
        _pendingProcessCount = 0;
        _pendingFileMutationCount = 0;
        _pendingRegistryPersistenceCount = 0;
        _pendingNetworkExternalCount = 0;
        _pendingBlockedNetworkCount = 0;
        _pendingApiSuspiciousCount = 0;
        _pendingSignalHighCriticalCount = 0;
        _pendingHasHostVerifiedTamper = false;
        _pendingHasHighSeverityHit = false;
        _pendingIsPartial = false;
        _pendingIsCriticalPartial = false;
        _pendingGapReason = null;
    }

    private static IReadOnlyList<string> UnionAttckIds(
        IReadOnlyList<string> existing,
        IReadOnlyList<string> incoming)
    {
        if (incoming.Count == 0)
        {
            return existing;
        }

        if (existing.Count == 0)
        {
            return incoming;
        }

        List<string>? merged = null;
        for (int i = 0; i < incoming.Count; i++)
        {
            string candidate = incoming[i];
            if (string.IsNullOrWhiteSpace(candidate))
            {
                continue;
            }

            bool present = false;
            for (int j = 0; j < existing.Count; j++)
            {
                if (string.Equals(existing[j], candidate, StringComparison.OrdinalIgnoreCase))
                {
                    present = true;
                    break;
                }
            }

            if (!present && merged is not null)
            {
                for (int j = 0; j < merged.Count; j++)
                {
                    if (string.Equals(merged[j], candidate, StringComparison.OrdinalIgnoreCase))
                    {
                        present = true;
                        break;
                    }
                }
            }

            if (!present)
            {
                merged ??= [.. existing];
                merged.Add(candidate);
            }
        }

        return merged ?? existing;
    }

    private static JuliusFindingInput BuildJuliusFindingInputFromMatch(
        OpenMatch match,
        CoreAstaRuleLayer coreLayer,
        TelemetrySignalSeverity severity,
        TelemetryTrustLevel trustLevel,
        ProcessTreeResolution tree) =>
        BuildJuliusFindingInputFromCatalog(
            ruleId: match.RuleId,
            groupKey: match.GroupKey,
            executionTreeGroup: tree.ExecutionTreeGroup,
            coreLayer: coreLayer,
            severity: severity,
            trustLevel: trustLevel,
            occurrences: 1,
            isCrossProcess: tree.IsCrossProcess,
            title: match.Hit.Title,
            entry: match.CatalogEntry);

    private static JuliusFindingInput BuildJuliusFindingInputFromCatalog(
        string ruleId,
        string groupKey,
        string executionTreeGroup,
        CoreAstaRuleLayer coreLayer,
        TelemetrySignalSeverity severity,
        TelemetryTrustLevel trustLevel,
        int occurrences,
        bool isCrossProcess,
        string? title,
        RuleCatalogEntry? entry,
        IReadOnlyList<string>? fallbackAttckIds = null,
        IReadOnlyList<string>? fallbackMaliciousAxes = null,
        bool fallbackIsStrong = false,
        bool fallbackCeiling30 = false)
    {
        List<string>? benignAxes = null;
        List<string>? maliciousAxes = null;
        List<JuliusAxisContribution>? benignContributions = null;
        List<JuliusAxisContribution>? maliciousContributions = null;

        if (entry is not null)
        {
            for (int i = 0; i < entry.Contributions.Count; i++)
            {
                RuleAxisContribution contribution = entry.Contributions[i];
                string axisKey = MapBehaviorAxisKey(contribution.Axis);
                var juliusContribution = new JuliusAxisContribution(
                    axisKey,
                    contribution.Points,
                    contribution.IsStrong,
                    contribution.IsPrimary);
                if (RuleCatalogMetadata.IsBenignAxis(contribution.Axis))
                {
                    benignAxes ??= [];
                    if (!benignAxes.Contains(axisKey, StringComparer.Ordinal))
                    {
                        benignAxes.Add(axisKey);
                    }

                    benignContributions ??= [];
                    benignContributions.Add(juliusContribution);
                }
                else
                {
                    maliciousAxes ??= [];
                    if (!maliciousAxes.Contains(axisKey, StringComparer.Ordinal))
                    {
                        maliciousAxes.Add(axisKey);
                    }

                    maliciousContributions ??= [];
                    maliciousContributions.Add(juliusContribution);
                }
            }
        }
        else if (fallbackMaliciousAxes is { Count: > 0 })
        {
            maliciousAxes = [.. fallbackMaliciousAxes];
        }

        bool ceiling30 = coreLayer != CoreAstaRuleLayer.Custom
            && (entry is not null
                ? entry.HardCeilingCap <= JuliusScoringEngine.HardCeilingKillChain
                : fallbackCeiling30);
        bool ceiling45 = coreLayer != CoreAstaRuleLayer.Custom
            && !ceiling30
            && entry is not null
            && entry.HardCeilingCap <= JuliusScoringEngine.HardCeilingIrreversibleEvasion;

        double? baseWeight = entry is not null && coreLayer != CoreAstaRuleLayer.Custom
            ? entry.BaseWeight
            : null;
        bool isStrong = entry?.IsStrong ?? fallbackIsStrong;
        IReadOnlyList<string>? attckIds = entry is { AttackIds.Count: > 0 }
            ? entry.AttackIds
            : fallbackAttckIds;

        return new JuliusFindingInput(
            RuleId: ruleId,
            GroupKey: groupKey,
            ExecutionTreeGroup: executionTreeGroup,
            Layer: coreLayer,
            Severity: severity,
            TrustLevel: trustLevel,
            Occurrences: occurrences,
            IsStrong: isStrong,
            IsIrreversibleCeiling30: ceiling30,
            IsIrreversibleCeiling45: ceiling45,
            IsCrossProcess: isCrossProcess,
            AttckIds: attckIds,
            BenignAxes: benignAxes,
            MaliciousAxes: maliciousAxes,
            Title: title,
            BaseWeight: baseWeight,
            BenignContributions: benignContributions,
            MaliciousContributions: maliciousContributions);
    }

    private static JuliusFindingInput ConvertFindingDtoToJuliusInput(DetectionFindingDto dto)
    {
        RuleCatalogEntry? entry = null;
        if (dto.Layer != CoreAstaRuleLayer.Custom)
        {
            _ = RuleCatalogMetadata.TryGet(dto.RuleId, out entry);
        }

        return BuildJuliusFindingInputFromCatalog(
            ruleId: dto.RuleId,
            groupKey: dto.GroupKey,
            executionTreeGroup: dto.ExecutionTreeGroup,
            coreLayer: dto.Layer,
            severity: dto.Severity,
            trustLevel: dto.TrustLevel,
            occurrences: dto.Occurrences,
            isCrossProcess: false,
            title: dto.Title,
            entry: entry,
            fallbackAttckIds: dto.AttckIds,
            fallbackMaliciousAxes: null,
            fallbackIsStrong: dto.IsStrong,
            fallbackCeiling30: false);
    }

    private static TelemetrySignalSeverity MapMatchSeverity(OpenMatch match, TelemetryTrustLevel trustLevel)
    {
        return match.Severity switch
        {
            "malicious" => trustLevel == TelemetryTrustLevel.HostVerified
                || match.CatalogEntry.HardCeilingCap <= JuliusScoringEngine.HardCeilingKillChain
                    ? TelemetrySignalSeverity.Critical
                    : TelemetrySignalSeverity.High,
            "suspicious" => match.Layer is MatcherAstaRuleLayer.Specific or MatcherAstaRuleLayer.ApiHook
                || match.CatalogEntry.HardCeilingCap < RuleCatalogMetadata.NoHardCeiling
                    ? TelemetrySignalSeverity.High
                    : TelemetrySignalSeverity.Medium,
            _ => TelemetrySignalSeverity.Info,
        };
    }

    private static CoreAstaRuleLayer MapLayer(MatcherAstaRuleLayer layer) =>
        layer switch
        {
            MatcherAstaRuleLayer.Generic => CoreAstaRuleLayer.Generic,
            MatcherAstaRuleLayer.ApiHook => CoreAstaRuleLayer.ApiHook,
            MatcherAstaRuleLayer.Specific => CoreAstaRuleLayer.Specific,
            MatcherAstaRuleLayer.Custom => CoreAstaRuleLayer.Custom,
            _ => CoreAstaRuleLayer.Generic,
        };

    private static string MapBehaviorAxisKey(BehaviorAxis axis) =>
        axis switch
        {
            BehaviorAxis.Installer => DetectionRadarAxes.Installer,
            BehaviorAxis.Updater => DetectionRadarAxes.Updater,
            BehaviorAxis.Browser => DetectionRadarAxes.Browser,
            BehaviorAxis.Developer => DetectionRadarAxes.Developer,
            BehaviorAxis.Utility => DetectionRadarAxes.Utility,
            BehaviorAxis.Office => DetectionRadarAxes.Office,
            BehaviorAxis.Stealer => DetectionRadarAxes.Stealer,
            BehaviorAxis.Ransomware => DetectionRadarAxes.Ransomware,
            BehaviorAxis.Backdoor => DetectionRadarAxes.Backdoor,
            BehaviorAxis.Miner => DetectionRadarAxes.Miner,
            BehaviorAxis.Worm => DetectionRadarAxes.Worm,
            BehaviorAxis.Loader => DetectionRadarAxes.Loader,
            _ => DetectionRadarAxes.Utility,
        };

    private static string BuildFindingId(
        int bootSeq,
        CoreAstaRuleLayer layer,
        string groupKey,
        string treeGroup) =>
        string.Create(CultureInfo.InvariantCulture, $"f:{bootSeq}:{(int)layer}:{groupKey}:{treeGroup}");

    private static DateTimeOffset ResolveBatchTimestamp(List<OpenEvent> events)
    {
        DateTimeOffset maxTs = DateTimeOffset.MinValue;
        for (int i = 0; i < events.Count; i++)
        {
            if (events[i].TimestampUtc > maxTs)
            {
                maxTs = events[i].TimestampUtc;
            }
        }

        return maxTs == DateTimeOffset.MinValue ? DateTimeOffset.UtcNow : maxTs;
    }

    private List<NeroProcessHighlight> BuildProcessHighlights(
        IReadOnlyList<TelemetryProcessRecord> processes,
        IReadOnlyList<DetectionFindingDto> findings,
        int bootSeq)
    {
        var findingCountsByPid = new Dictionary<int, int>();
        for (int i = 0; i < findings.Count; i++)
        {
            DetectionFindingDto finding = findings[i];
            if (finding.LeadPid > 0 && finding.Severity >= TelemetrySignalSeverity.Low)
            {
                findingCountsByPid[finding.LeadPid] = findingCountsByPid.GetValueOrDefault(finding.LeadPid) + Math.Max(1, finding.Occurrences);
            }
        }

        var list = new List<NeroProcessHighlight>(processes.Count);
        for (int i = 0; i < processes.Count; i++)
        {
            TelemetryProcessRecord p = processes[i];
            int signalCount = 0;
            if (p.ProcessId > 0)
            {
                DateTimeOffset started = p.StartedAtUtc == default ? DateTimeOffset.UtcNow : p.StartedAtUtc.ToUniversalTime();
                string instanceKey = p.ProcessStartKey > 0
                    ? string.Create(CultureInfo.InvariantCulture, $"b:{bootSeq}:k:{p.ProcessStartKey}")
                    : string.Create(CultureInfo.InvariantCulture, $"b:{bootSeq}:p:{p.ProcessId}:{started.UtcTicks}");
                if (_processRollups.TryGetValue(instanceKey, out ProcessRollupAccumulator? rollup))
                {
                    signalCount = rollup.TotalCount;
                }
                else
                {
                    signalCount = findingCountsByPid.GetValueOrDefault(p.ProcessId);
                }
            }

            list.Add(EnrichProcessHighlightWithTrust(p, signalCount));
        }

        return list;
    }

    private List<NeroArtifactHighlight> BuildArtifactHighlights(IReadOnlyList<TelemetryFileEvent> files)
    {
        var list = new List<NeroArtifactHighlight>(files.Count);
        for (int i = 0; i < files.Count; i++)
        {
            list.Add(EnrichArtifactHighlightWithSignature(files[i]));
        }

        return list;
    }

    private static List<NeroNetworkHighlight> BuildNetworkHighlights(IReadOnlyList<TelemetryNetworkEvent> network)
    {
        var list = new List<NeroNetworkHighlight>(network.Count);
        for (int i = 0; i < network.Count; i++)
        {
            TelemetryNetworkEvent n = network[i];
            list.Add(new NeroNetworkHighlight(
                Protocol: n.Protocol,
                RemotePort: n.RemotePort,
                IsBlocked: n.IsBlocked,
                SanitizedDestination: !string.IsNullOrWhiteSpace(n.DomainName) ? n.DomainName : n.RemoteEndpoint,
                ConnectionCount: 1));
        }

        return list;
    }

    private static List<OpenRuleSession.StartMarker> CollectAndClearDirtyMarkers(AstaRuleBatchEvaluator evaluator)
    {
        var merged = new Dictionary<(int Pid, ulong Key), (long Ticks, int Fields, Dictionary<uint, byte[]> PerPackPending)>();

        foreach (KeyValuePair<string, OpenRuleSession> pair in evaluator.SessionsByPackId)
        {
            OpenRuleSession session = pair.Value;
            if (!session.HasDirtyStartMarkers)
            {
                continue;
            }

            uint packHash = ComputeFnv1a32(pair.Key);
            IReadOnlyList<OpenRuleSession.StartMarker> dirty = session.GetDirtyStartMarkers();
            for (int i = 0; i < dirty.Count; i++)
            {
                OpenRuleSession.StartMarker m = dirty[i];
                if (m.Pid <= 0 || m.Key == 0 || m.Key > long.MaxValue || m.Ticks <= 0)
                {
                    continue;
                }

                (int Pid, ulong Key) id = (m.Pid, m.Key);
                if (!merged.TryGetValue(id, out (long Ticks, int Fields, Dictionary<uint, byte[]> PerPackPending) entry))
                {
                    entry = (m.Ticks, m.Fields, new Dictionary<uint, byte[]>());
                }
                else
                {
                    entry.Fields |= m.Fields;
                }

                if (m.Pending is { Length: > 0 })
                {
                    entry.PerPackPending[packHash] = m.Pending;
                }

                merged[id] = entry;
            }

            session.ClearDirtyStartMarkers();
        }

        return EncodeMergedMarkers(merged);
    }

    private static List<OpenRuleSession.StartMarker> CaptureMergedMarkers(AstaRuleBatchEvaluator evaluator)
    {
        var merged = new Dictionary<(int Pid, ulong Key), (long Ticks, int Fields, Dictionary<uint, byte[]> PerPackPending)>();

        foreach (KeyValuePair<string, OpenRuleSession> pair in evaluator.SessionsByPackId)
        {
            OpenRuleSession session = pair.Value;
            uint packHash = ComputeFnv1a32(pair.Key);
            OpenRuleSession.StartMarker[] captured = session.CaptureStarts();
            for (int i = 0; i < captured.Length; i++)
            {
                OpenRuleSession.StartMarker m = captured[i];
                if (m.Pid <= 0 || m.Key == 0 || m.Key > long.MaxValue || m.Ticks <= 0)
                {
                    continue;
                }

                (int Pid, ulong Key) id = (m.Pid, m.Key);
                if (!merged.TryGetValue(id, out (long Ticks, int Fields, Dictionary<uint, byte[]> PerPackPending) entry))
                {
                    entry = (m.Ticks, m.Fields, new Dictionary<uint, byte[]>());
                }
                else
                {
                    entry.Fields |= m.Fields;
                }

                if (m.Pending is { Length: > 0 })
                {
                    entry.PerPackPending[packHash] = m.Pending;
                }

                merged[id] = entry;
            }
        }

        return EncodeMergedMarkers(merged);
    }

    private static List<OpenRuleSession.StartMarker> EncodeMergedMarkers(
        Dictionary<(int Pid, ulong Key), (long Ticks, int Fields, Dictionary<uint, byte[]> PerPackPending)> merged)
    {
        var result = new List<OpenRuleSession.StartMarker>(merged.Count);
        foreach (KeyValuePair<(int Pid, ulong Key), (long Ticks, int Fields, Dictionary<uint, byte[]> PerPackPending)> pair in merged)
        {
            byte[]? pendingBlob = EncodeMultiPackPending(pair.Value.PerPackPending);
            result.Add(new OpenRuleSession.StartMarker(
                pair.Key.Pid,
                pair.Key.Key,
                pair.Value.Ticks,
                pair.Value.Fields,
                pendingBlob));
        }

        return result;
    }

    private void RestoreMarkersIntoEvaluator(
        AstaRuleBatchEvaluator evaluator,
        List<OpenRuleSession.StartMarker> persistedMarkers)
    {
        foreach (KeyValuePair<string, OpenRuleSession> pair in evaluator.SessionsByPackId)
        {
            OpenRuleSession session = pair.Value;
            if (!session.TracksProcessStarts)
            {
                continue;
            }

            uint packHash = ComputeFnv1a32(pair.Key);
            var packMarkers = new List<OpenRuleSession.StartMarker>(persistedMarkers.Count);
            var seen = new HashSet<(int, ulong)>();

            for (int i = 0; i < persistedMarkers.Count; i++)
            {
                OpenRuleSession.StartMarker m = persistedMarkers[i];
                if (m.Pid <= 0 || m.Key is 0 or > long.MaxValue || m.Ticks <= 0 || m.Fields < 0)
                {
                    continue;
                }

                if (!seen.Add((m.Pid, m.Key)))
                {
                    continue;
                }

                byte[]? packPending = DecodePackPending(m.Pending, packHash);
                packMarkers.Add(new OpenRuleSession.StartMarker(m.Pid, m.Key, m.Ticks, m.Fields, packPending));
            }

            if (packMarkers.Count == 0)
            {
                continue;
            }

            try
            {
                session.RestoreStartMarkers(packMarkers);
            }
            catch (InvalidDataException)
            {
                // Retry without Pending bitmaps if rule counts changed across upgrade/toggle.
                var stripped = new List<OpenRuleSession.StartMarker>(packMarkers.Count);
                for (int i = 0; i < packMarkers.Count; i++)
                {
                    OpenRuleSession.StartMarker m = packMarkers[i];
                    stripped.Add(new OpenRuleSession.StartMarker(m.Pid, m.Key, m.Ticks, m.Fields, null));
                }

                try
                {
                    session.RestoreStartMarkers(stripped);
                }
                catch (InvalidDataException ex)
                {
                    LogMarkerRestoreSkipped(_logger, _sandboxId, pair.Key, ex);
                }
            }
        }
    }

    private static byte[]? EncodeMultiPackPending(Dictionary<uint, byte[]> perPack)
    {
        if (perPack.Count == 0)
        {
            return null;
        }

        int totalSize = 6; // 4-byte magic + 2-byte count
        foreach (byte[] payload in perPack.Values)
        {
            totalSize += 6 + payload.Length; // 4-byte packHash + 2-byte len + bytes
        }

        byte[] buffer = new byte[totalSize];
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(0, 4), MultiPackMarkerMagic);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(4, 2), (ushort)perPack.Count);

        int offset = 6;
        foreach (KeyValuePair<uint, byte[]> pair in perPack)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(offset, 4), pair.Key);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(offset + 4, 2), (ushort)pair.Value.Length);
            pair.Value.CopyTo(buffer, offset + 6);
            offset += 6 + pair.Value.Length;
        }

        return buffer;
    }

    private static byte[]? DecodePackPending(byte[]? blob, uint packHash)
    {
        if (blob is null || blob.Length == 0)
        {
            return null;
        }

        if (blob.Length >= 6 && BinaryPrimitives.ReadInt32LittleEndian(blob.AsSpan(0, 4)) == MultiPackMarkerMagic)
        {
            ushort count = BinaryPrimitives.ReadUInt16LittleEndian(blob.AsSpan(4, 2));
            int offset = 6;
            for (int i = 0; i < count && offset + 6 <= blob.Length; i++)
            {
                uint idHash = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(offset, 4));
                ushort len = BinaryPrimitives.ReadUInt16LittleEndian(blob.AsSpan(offset + 4, 2));
                offset += 6;
                if (offset + len > blob.Length)
                {
                    return null;
                }

                if (idHash == packHash)
                {
                    return blob.AsSpan(offset, len).ToArray();
                }

                offset += len;
            }

            return null;
        }

        // Legacy raw single-pack pending bitmap.
        return blob;
    }

    private static uint ComputeFnv1a32(string text)
    {
        uint hash = 2166136261u;
        for (int i = 0; i < text.Length; i++)
        {
            hash ^= char.ToLowerInvariant(text[i]);
            hash *= 16777619u;
        }

        return hash;
    }

    [LoggerMessage(
        EventId = 2621,
        Level = LogLevel.Warning,
        Message = "Async live decision model call failed for sandbox {SandboxId} (slice={SliceIndex}); retaining offline baseline: {Reason}")]
    private static partial void LogAsyncDecisionModelFailed(
        ILogger logger,
        string sandboxId,
        int sliceIndex,
        string reason);

    [LoggerMessage(
        EventId = 2622,
        Level = LogLevel.Debug,
        Message = "Skipped restoring incompatible Asta process markers for sandbox {SandboxId} pack '{PackId}'.")]
    private static partial void LogMarkerRestoreSkipped(
        ILogger logger,
        string sandboxId,
        string packId,
        Exception exception);
}
