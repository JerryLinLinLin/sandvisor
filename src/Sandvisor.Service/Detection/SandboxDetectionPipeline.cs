using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Networking;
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
    AsyncDecisionDispatchPlan? AsyncDecisionPlan,
    IReadOnlyList<StaticProfileDbRecord>? StaticProfiles = null);

internal sealed record AsyncDecisionDispatchPlan(
    int BootSeq,
    int TargetSliceIndex,
    int PreviousScoreBeforeTarget,
    string ZeroGuestStringPrompt,
    string TriggerReason,
    bool IsFinalEvaluation = false,
    bool TriggeredFirstCriticalBypass = false,
    int SessionFindingCount = 0,
    int SessionProcessCount = 0,
    int SessionFileMutationCount = 0,
    int SessionRegistryPersistenceCount = 0,
    int SessionNetworkExternalCount = 0,
    int SessionApiSuspiciousCount = 0,
    int SessionBlockedNetworkCount = 0);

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
    private const double EarlyBaselineFlushSeconds = 1.5;
    private const double MaxActiveStepPerBatchSeconds = 15.0;
    private const int MaxRetainedBackfillSlices = 64;
    private const int MaxRedactedEventRingEntries = 512;
    private const int MaxProcessStartRingEntries = 256;
    private const int MaxZone2ActivityItemsPerBucket = 24;
    private const int MaxEvidenceSnippetsPerFinding = 4;
    private const int MaxHcnEgressWindowEntries = 256;
    private const int MaxSessionFindings = 2_048;
    private const int MaxProcessRollups = 4_096;
    private const int MaxTrackedWorkloads = 1_024;
    private const int TrackedWorkloadEvictBatch = 128;
    private const int MultiPackMarkerMagic = 0x31505653; // "SVP1"

    private static readonly TimeSpan s_interimReportCooldown = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_finalDecisionTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_hcnEgressRollingWindow = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_recentWorkloadExitWindow = TimeSpan.FromSeconds(60);

    private static readonly HashSet<string> s_browserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "msedge.exe",
        "chrome.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "iexplore.exe",
    };

    private static readonly HashSet<string> s_executableDropExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe",
        ".dll",
        ".sys",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".hta",
        ".msi",
        ".scr",
        ".com",
        ".lnk",
        ".cpl",
        ".ocx",
    };

    private readonly record struct RedactedProcessStartEntry(
        int ProcessId,
        ulong ProcessStartKey,
        int ParentProcessId,
        string ClusterId,
        string ProcessName,
        string DirBucket,
        string? RedactedCommandLine,
        bool IsBrowser,
        bool IsUntrustedOrLolBin);

    private readonly record struct TrackedWorkloadLifetime(
        bool IsAlive,
        DateTimeOffset? ExitedAtUtc);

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
    private readonly ServiceHostProxyResolver? _hostProxyResolver;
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

    /// <summary>
    /// The guest repeats these signals for every caller and target, so that a harmless one cannot hide a hostile one.
    /// They still describe one habit of the process, so the score counts them once.
    /// </summary>
    private static readonly FrozenSet<string> s_ruleIdsCountedOncePerProcess =
        FrozenSet.Create(StringComparer.Ordinal, "SV.Hook.Evasion.UnhookProtectText", "SV.Hook.Inject.ProcessHollowing");

    private readonly HashSet<(string RuleId, int ProcessId, ulong ProcessStartKey)> _countedOnce = [];
    private readonly List<JuliusBackfillSliceRecord> _backfillHistory = [];
    private readonly HashSet<string> _observedBenignFeatures = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, double> _offlineFileEntropiesByPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(bool IsSignal, long Sequence), OpenEvent> _recentRawEventsBySeq = [];
    private readonly Dictionary<(bool IsSignal, long Sequence), string> _redactedEventSummariesBySeq = [];
    private readonly Queue<(bool IsSignal, long Sequence)> _redactedEventSeqOrder = new();
    private readonly Dictionary<(int Pid, ulong StartKey), RedactedProcessStartEntry> _processStartRingByKey = [];
    private readonly Dictionary<ulong, (int Pid, ulong StartKey)> _processStartRingByStartKey = [];
    private readonly Queue<(int Pid, ulong StartKey)> _processStartRingOrder = new();
    private readonly List<string> _zone2NetworkEndpoints = [];
    private readonly List<string> _zone2NotableFiles = [];
    private readonly List<string> _zone2PersistenceWrites = [];
    private readonly List<string> _zone2ScriptTokens = [];
    private readonly List<string> _zone2SuspiciousApiCalls = [];
    private readonly Queue<(DateTimeOffset TimestampUtc, long Bytes)> _hcnEgressWindow = new();
    private readonly Dictionary<(int Pid, ulong StartKey), TrackedWorkloadLifetime> _trackedWorkloads = [];
    private readonly DiagnosticRedactor _contextRedactor = new();

    private string _sandboxName;
    private string? _ownerSid;
    private IReadOnlyList<string>? _mappedHostPathPrefixes;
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
    private int _sessionProcessCount;
    private int _sessionFileMutationCount;
    private int _sessionRegistryPersistenceCount;
    private int _sessionNetworkExternalCount;
    private int _sessionBlockedNetworkCount;
    private int _sessionApiSuspiciousCount;
    private int _sessionSignalHighCriticalCount;
    private int _pendingNewUntrustedOrLolBinProcesses;
    private int _pendingNewUnsignedOnlyProcesses;
    private int _pendingNewNonBrowserProcesses;
    private int _pendingNewExecutableDrops;
    private int _pendingNewPersistenceWrites;
    private int _pendingNewNonBrowserExternalEndpoints;
    private int _pendingNewBlockedNetworkEvents;
    private int _pendingNewScriptOrAmsiEvents;
    private int _pendingNewApiSuspiciousEvents;
    private int _pendingNewNonCacheFileMutations;
    private int _pendingNewFindingOccurrences;
    private long _hostEgressTotalBytes;
    private long _pendingHostEgressDeltaBytes;
    private long _lastHcnEgressRolling60sBytes;
    private bool _pendingHostEgressSubstantive;
    private bool _pendingHasHostVerifiedTamper;
    private bool _pendingHasHighSeverityHit;
    private bool _pendingIsPartial;
    private bool _pendingIsCriticalPartial;
    private string? _pendingGapReason;
    private int _decisionCallInFlight;
    private int _reportGenerationInFlight;
    private long _lastInterimReportTimestampUtcTicks;
    private readonly Lock _decisionCallControlLock = new();
    private CancellationTokenSource? _activeDecisionCallCts;
    private JuliusDecisionCallTier _activeDecisionCallTier = JuliusDecisionCallTier.NormalEvent;
    private int _consecutiveDecisionFailures;
    private long _decisionCircuitOpenUntilTimestamp;
    private int _lastModelSessionFindingCount;
    private int _lastModelSessionProcessCount;
    private int _lastModelSessionFileMutationCount;
    private int _lastModelSessionPersistenceCount;
    private int _lastModelSessionNetworkCount;
    private int _lastModelSessionApiSuspiciousCount;
    private int _lastModelSessionBlockedNetCount;

    private const int DecisionCircuitBreakerFailureThreshold = 3;
    private static readonly TimeSpan s_decisionCircuitBreakerCooldown = TimeSpan.FromSeconds(120);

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
        HostAuthenticodeVerifier? authenticodeVerifier = null,
        ServiceHostProxyResolver? hostProxyResolver = null,
        ActorExemptionSet? exemptions = null)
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
        _hostProxyResolver = hostProxyResolver;
        _logger = logger ?? NullLogger.Instance;
        _timestampProvider = timestampProvider ?? Stopwatch.GetTimestamp;
        _processTrustTable = processTrustTable ?? new ProcessTrustTable(_timestampProvider);
        _authenticodeVerifier = authenticodeVerifier;
        _exemptions = exemptions ?? ActorExemptionSet.BuiltIn;

        _bootSeq = 1;
        _adapter = new DetectionEventAdapter(_bootSeq, _timestampProvider);
        _adapter.AttachVerifiedLocalAppDataBrowserChecker(IsHostVerifiedLocalAppDataBrowser);
        _adapter.AttachProcessUntrustedChecker(IsProcessConfirmedUntrustedOrMixedTrust);
        _adapter.AttachProcessTrustLookup(_processTrustTable.TryGetProcessTrust);
        _adapter.AttachInjectionRecorder(_processTrustTable.RecordInjection);
        _adapter.AttachOpenIdentityChecker(CanPrepareOwnChild);
        _ruleSelectionRevision = _rulePackManager.SelectionRevision;
        _evaluator = new AstaRuleBatchEvaluator(_rulePackManager.GetActiveRuleSets());
        _juliusState = new JuliusStateSnapshot(BootSeq: _bootSeq);
    }

    public string SandboxId => _sandboxId;

    public int BootSeq => _bootSeq;

    public string? OwnerSid => _ownerSid;

    public bool IsFinalized => _finalized;

    public bool HasPendingSliceWork =>
        !_finalized
        && (JuliusScoringEngine.HasActivityFinding(_pendingSliceFindings)
            || _pendingProcessCount > 0
            || _pendingFileMutationCount > 0
            || _pendingRegistryPersistenceCount > 0
            || _pendingNetworkExternalCount > 0
            || _pendingBlockedNetworkCount > 0
            || _pendingApiSuspiciousCount > 0
            || _pendingSignalHighCriticalCount > 0
            || _pendingHasHostVerifiedTamper
            || _pendingHostEgressSubstantive
            || HasPendingSemanticDeltaActivity()
            || _adapter.HasOverdueStart
            || _heldMatches.Count > 0
            || _heldConditionalMatches.Count > 0
            || _adapter.HasPendingHostNetworkAttribution);

    internal void MarkFinalized()
    {
        _finalized = true;
        CancelInFlightDecisionCall();
    }

    private void CancelInFlightDecisionCall()
    {
        lock (_decisionCallControlLock)
        {
            if (_activeDecisionCallCts is not null)
            {
                try
                {
                    _activeDecisionCallCts.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }

                _activeDecisionCallCts = null;
            }

            _decisionCallInFlight = 0;
        }
    }

    public void SetMappedHostPathPrefixes(IReadOnlyList<string>? prefixes) =>
        _mappedHostPathPrefixes = TelemetryContextRedactor.NormalizeMappedHostPrefixes(prefixes);

    /// <summary>
    /// Records incremental and total Host HCN endpoint egress bytes. Returns <see langword="true"/>
    /// and marks pending slice work when an active tracked user workload is alive (or exited within
    /// 60 seconds) AND 60-second rolling egress reaches at least 65,536 bytes.
    /// </summary>
    public bool RecordHostHcnEgressBytes(
        long incrementalBytes,
        long totalBytes,
        DateTimeOffset timestampUtc)
    {
        DateTimeOffset ts = timestampUtc == default ? DateTimeOffset.UtcNow : timestampUtc.ToUniversalTime();
        long safeTotal = Math.Max(0L, totalBytes);
        if (safeTotal > _hostEgressTotalBytes)
        {
            _hostEgressTotalBytes = safeTotal;
        }

        long safeDelta = Math.Max(0L, incrementalBytes);
        if (safeDelta > 0L)
        {
            _pendingHostEgressDeltaBytes = checked(_pendingHostEgressDeltaBytes + safeDelta);
            if (_hcnEgressWindow.Count >= MaxHcnEgressWindowEntries)
            {
                _ = _hcnEgressWindow.Dequeue();
            }

            _hcnEgressWindow.Enqueue((ts, safeDelta));
        }

        long rolling60s = PruneAndComputeHcnEgressRolling60s(ts);

        bool workloadActive = HasActiveTrackedUserWorkloadAt(ts);
        bool qualifies = workloadActive && rolling60s >= JuliusScoringEngine.PeriodicHostEgressDeltaThresholdBytes;
        if (qualifies)
        {
            _pendingHostEgressSubstantive = true;
            _pendingSliceStartUtc ??= ts;
            if (!_pendingSliceEndUtc.HasValue || ts > _pendingSliceEndUtc.Value)
            {
                _pendingSliceEndUtc = ts;
            }

            _lastActiveSliceTimestamp ??= _timestampProvider();
        }

        return qualifies;
    }

    /// <summary>
    /// Flushes the pending detection slice (or expired host-network attribution entries and held matches) if
    /// <see cref="HasPendingSliceWork"/> is <see langword="true"/> and any slice flush window
    /// (1.0s high-severity, 1.5s early_baseline substantive, or 5.0s regular) is due.
    /// </summary>
    public bool TryFlushPendingSliceIfDue(
        DateTimeOffset nowUtc,
        out DetectionBatchOutput? output)
    {
        output = null;
        if (_finalized)
        {
            return false;
        }

        DateTimeOffset normalizedNow = nowUtc == default ? DateTimeOffset.UtcNow : nowUtc.ToUniversalTime();

        var expiredHostEvents = new List<OpenEvent>();
        if (_adapter.HasPendingHostNetworkAttribution)
        {
            _ = _adapter.DrainExpiredPendingHostNetworkEvents(flushAll: false, expiredHostEvents);
        }

        _adapter.DrainUnconfirmedStarts(flushAll: false, expiredHostEvents);

        if (expiredHostEvents.Count == 0 && !HasPendingSliceWork)
        {
            return false;
        }

        long nowMono = _timestampProvider();
        double activeDelta = ComputeActiveDeltaSinceLastSlice(nowMono);
        bool earlyBaselineDue = IsEarlyBaselineSubstantiveFlushDue(activeDelta);
        bool highSevDue = _pendingHasHighSeverityHit
            && (_nextSliceIndex == 0 || activeDelta >= HighSeveritySliceThrottleSeconds);
        bool regularDue = activeDelta >= RegularSliceWindowSeconds;

        if (expiredHostEvents.Count == 0
            && !earlyBaselineDue
            && !highSevDue
            && !regularDue
            && !HasDecidedHeldMatch(nowMono))
        {
            return false;
        }

        output = EvaluateAdaptedEventsCore(
            events: expiredHostEvents,
            preBatchGaps: EventCategoryMask.None,
            coincidences: null,
            batchTimestampUtc: normalizedNow,
            forceFlushSlice: earlyBaselineDue || highSevDue || regularDue,
            isFinalEvaluation: false);
        return output.Slice is not null || output.Findings.Count > 0 || output.DirtyProcessMarkers.Count > 0;
    }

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

    public void SyncExcludedInfrastructurePrefixes(IEnumerable<string>? prefixes) =>
        _processTrustTable.SyncExcludedInfrastructurePrefixes(prefixes);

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

        if (bootChanged && TryReleaseHeldMatches(DateTimeOffset.UtcNow, out DetectionBatchOutput? released))
        {
            PersistBatchOutput(db, released!);
        }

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
            _sessionProcessCount = 0;
            _sessionFileMutationCount = 0;
            _sessionRegistryPersistenceCount = 0;
            _sessionNetworkExternalCount = 0;
            _sessionBlockedNetworkCount = 0;
            _sessionApiSuspiciousCount = 0;
            _sessionSignalHighCriticalCount = 0;
            _sessionFindings.Clear();
            _sessionJuliusFindings.Clear();
            _sessionProfileFindings.Clear();
            _backfillHistory.Clear();
            _observedBenignFeatures.Clear();
            _processRollups.Clear();
            _persistedStaticProfileHashes.Clear();
            _offlineFileEntropiesByPath.Clear();
            _offlineFileSignaturesByPath.Clear();
            _recentRawEventsBySeq.Clear();
            _questionedProcesses.Clear();
            _countedOnce.Clear();
            _redactedEventSummariesBySeq.Clear();
            _redactedEventSeqOrder.Clear();
            _processStartRingByKey.Clear();
            _processStartRingByStartKey.Clear();
            _processStartRingOrder.Clear();
            _zone2NetworkEndpoints.Clear();
            _zone2NotableFiles.Clear();
            _zone2PersistenceWrites.Clear();
            _zone2ScriptTokens.Clear();
            _zone2SuspiciousApiCalls.Clear();
            _lastModelSessionFindingCount = 0;
            _lastModelSessionProcessCount = 0;
            _lastModelSessionFileMutationCount = 0;
            _lastModelSessionPersistenceCount = 0;
            _lastModelSessionNetworkCount = 0;
            _lastModelSessionApiSuspiciousCount = 0;
            _lastModelSessionBlockedNetCount = 0;
            _consecutiveDecisionFailures = 0;
            _decisionCircuitOpenUntilTimestamp = 0L;
            _hcnEgressWindow.Clear();
            _trackedWorkloads.Clear();
            _hostEgressTotalBytes = 0L;
            _lastHcnEgressRolling60sBytes = 0L;
            _finalized = false;
            _lastActiveSliceTimestamp = null;

            // Seed existing boot processes (ordered by StartedAtUtc ASC) so ExecutionTreeGroup
            // attribution and lsass.exe PID tracking survive .vmrs resume and service restarts.
            List<TelemetryProcessRecord> existingProcesses = db.LoadBootProcesses(_bootSeq);
            for (int i = 0; i < existingProcesses.Count; i++)
            {
                _adapter.SeedProcessFromDb(existingProcesses[i]);
                TrackWorkloadLifetime(existingProcesses[i]);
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
                if (f.Layer != CoreAstaRuleLayer.Custom
                    && f.RuleId.StartsWith(ActorExemption.FindingRuleIdPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                TrackSessionFinding(f.FindingId, ConvertFindingDtoToJuliusInput(f), f.Occurrences, f.LeadPid);
                if (f.Layer != CoreAstaRuleLayer.Custom
                    && RuleCatalogMetadata.TryGet(f.RuleId, out RuleCatalogEntry? catalogEntry)
                    && catalogEntry is not null)
                {
                    TrackBenignFeatures(catalogEntry);
                }

                if (f.Layer != CoreAstaRuleLayer.Custom
                    && f.TrustLevel == TelemetryTrustLevel.HostVerified
                    && (string.Equals(f.RuleId, "HostAudit.GuestAgentBinaryTamperedOnDisk", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(f.RuleId, "SV.Host.Agent.BinaryTampered", StringComparison.OrdinalIgnoreCase)))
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
            signatureAnomalies: signatureAnomalies,
            apiRecordsDeclined: batch.CategoryDropDelta is { ApiShed: > 0 });
    }

    public DetectionBatchOutput EvaluateHostFeedBatch(
        IReadOnlyList<TelemetryNetworkEvent>? hostNetworkEvents,
        IReadOnlyList<TelemetrySecuritySignal>? hostSecuritySignals,
        bool forceFlush)
    {
        var events = new List<OpenEvent>();
        _adapter.AdaptHostEvents(
            hostNetworkEvents,
            hostSecuritySignals,
            events,
            deferUnattributedHostEvents: !forceFlush);

        bool hasCriticalTamper = false;
        if (hostNetworkEvents is { Count: > 0 })
        {
            for (int i = 0; i < hostNetworkEvents.Count; i++)
            {
                if (hostNetworkEvents[i].IsBlocked)
                {
                    _pendingBlockedNetworkCount++;
                    _pendingNewBlockedNetworkEvents++;
                }
                else
                {
                    _pendingNetworkExternalCount++;
                    _pendingNewNonBrowserExternalEndpoints++;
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

        if (diff.OfflineStaticProfilesByPath is { Count: > 0 } offlineStaticProfiles)
        {
            foreach (StaticCapabilityProfile staticProfile in offlineStaticProfiles.Values)
            {
                if (staticProfile is not null)
                {
                    RecordStaticCapabilityProfile(staticProfile);
                }
            }
        }
        else if (diff.FileDiffsByPath is { Count: > 0 } fileDiffs)
        {
            foreach (OfflineDiskFileDiff fileDiff in fileDiffs.Values)
            {
                if (fileDiff?.StaticProfile is not null)
                {
                    RecordStaticCapabilityProfile(fileDiff.StaticProfile);
                }
            }
        }

        var events = new List<OpenEvent>();
        _adapter.AdaptOfflineDiff(diff, scannedAtUtc, events);

        _pendingFileMutationCount += diff.Files.Count;
        _pendingNewNonCacheFileMutations += diff.Files.Count;
        if (diff.RegistryChanges is { Count: > 0 })
        {
            for (int i = 0; i < diff.RegistryChanges.Count; i++)
            {
                if (diff.RegistryChanges[i].IsPersistence)
                {
                    _pendingRegistryPersistenceCount++;
                    _pendingNewPersistenceWrites++;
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
        var trailingEvents = new List<OpenEvent>();
        if (_adapter.HasPendingHostNetworkAttribution)
        {
            _ = _adapter.DrainExpiredPendingHostNetworkEvents(flushAll: true, trailingEvents);
        }

        _adapter.DrainUnconfirmedStarts(flushAll: true, trailingEvents);

        return EvaluateAdaptedEventsCore(
            events: trailingEvents,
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

        if (output.StaticProfiles is { Count: > 0 })
        {
            db.UpsertStaticProfiles(output.StaticProfiles);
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

        int budget = JuliusScoringEngine.DefaultDecisionCallBudget;
        int windowCallsUsed = _juliusState.RecentDecisionCalls is not null
            ? JuliusScoringEngine.CountCallsInSlidingWindow(
                _juliusState.RecentDecisionCalls,
                _juliusState.ActiveElapsedSec,
                _juliusState.DecisionCallsUsed)
            : JuliusScoringEngine.CountCallsInSlidingWindow(
                _juliusState.RecentDecisionCallElapsedSecs,
                _juliusState.ActiveElapsedSec,
                _juliusState.DecisionCallsUsed);

        // Strictly reserve slot #24 (budget - 1 = 23 non-final cap) for IsFinalEvaluation == true.
        int effectiveCap = plan.IsFinalEvaluation ? budget : Math.Max(0, budget - 1);
        if (windowCallsUsed >= effectiveCap)
        {
            return false;
        }

        // Zero cross-SID fallback: if owner has no remote LiveDecision profile configured, stay offline.
        (ModelProfileSummaryDto? activeProfile, _) = _modelVaultStore.GetActiveDecisionMetadata(_ownerSid);
        if (activeProfile is null)
        {
            return false;
        }

        // Per-sandbox circuit breaker: after 3 consecutive remote failures, pause non-final calls for 120s.
        if (!plan.IsFinalEvaluation)
        {
            long openUntil = Volatile.Read(ref _decisionCircuitOpenUntilTimestamp);
            if (openUntil != 0L && Stopwatch.GetElapsedTime(_timestampProvider(), openUntil) > TimeSpan.Zero)
            {
                return false;
            }
        }

        JuliusDecisionCallTier triggerTier = plan.IsFinalEvaluation
            ? JuliusDecisionCallTier.FinalEvaluation
            : JuliusScoringEngine.ClassifyTriggerTier(plan.TriggerReason);

        if (plan.IsFinalEvaluation)
        {
            CancelInFlightDecisionCall();
        }
        else
        {
            bool reserved = false;
            lock (_decisionCallControlLock)
            {
                if (_decisionCallInFlight == 0)
                {
                    _decisionCallInFlight = 1;
                    _activeDecisionCallCts = null;
                    _activeDecisionCallTier = triggerTier;
                    reserved = true;
                }
                else if (triggerTier == JuliusDecisionCallTier.ReservedHighRisk
                    && _activeDecisionCallTier is not (JuliusDecisionCallTier.ReservedHighRisk or JuliusDecisionCallTier.FinalEvaluation))
                {
                    // Tier-1 preemption: a high-risk critical/ceiling transition cancels any slower
                    // non-critical in-flight call (e.g. a 15s periodic LLM call) and takes the slot atomically.
                    if (_activeDecisionCallCts is not null)
                    {
                        try
                        {
                            _activeDecisionCallCts.Cancel();
                        }
                        catch (ObjectDisposedException)
                        {
                        }

                        _activeDecisionCallCts = null;
                    }

                    _activeDecisionCallTier = triggerTier;
                    reserved = true;
                }
            }

            if (!reserved)
            {
                return false;
            }
        }

        List<double> updatedRecentCalls = JuliusScoringEngine.AppendAndPruneSlidingWindowCall(
            _juliusState.RecentDecisionCallElapsedSecs,
            _juliusState.ActiveElapsedSec,
            budget);
        List<JuliusDecisionCallRecord> updatedRecentCallRecords = JuliusScoringEngine.AppendAndPruneSlidingWindowCallRecord(
            _juliusState.RecentDecisionCalls,
            _juliusState.ActiveElapsedSec,
            triggerTier,
            budget);

        int updatedMilestoneStreak = _juliusState.SemanticMilestoneStreak;
        double? updatedLastMilestoneElapsedSec = _juliusState.LastSemanticMilestoneElapsedSec;
        if (triggerTier == JuliusDecisionCallTier.SemanticMilestone)
        {
            if (updatedLastMilestoneElapsedSec.HasValue
                && (_juliusState.ActiveElapsedSec - updatedLastMilestoneElapsedSec.Value) >= 120.0)
            {
                updatedMilestoneStreak = 0;
            }

            updatedMilestoneStreak = checked(updatedMilestoneStreak + 1);
            updatedLastMilestoneElapsedSec = _juliusState.ActiveElapsedSec;
        }

        _juliusState = _juliusState with
        {
            DecisionCallsUsed = checked(_juliusState.DecisionCallsUsed + 1),
            LastDecisionRequestElapsedSec = _juliusState.ActiveElapsedSec,
            HasUsedFirstCriticalBypass = _juliusState.HasUsedFirstCriticalBypass || plan.TriggeredFirstCriticalBypass,
            HasCompletedEarlyBaseline = true,
            RecentDecisionCallElapsedSecs = updatedRecentCalls,
            RecentDecisionCalls = updatedRecentCallRecords,
            SemanticMilestoneStreak = updatedMilestoneStreak,
            LastSemanticMilestoneElapsedSec = updatedLastMilestoneElapsedSec,
        };
        stateToPersist = _juliusState;
        return true;
    }

    public void ReleaseReservedDecisionDispatchSlot()
    {
        lock (_decisionCallControlLock)
        {
            _activeDecisionCallCts = null;
            _decisionCallInFlight = 0;
        }
    }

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

        if (plan.IsFinalEvaluation)
        {
            throw new InvalidOperationException("Final evaluation plans must execute via QueryReservedFinalDecisionAsync.");
        }

        string? capturedOwnerSid = _ownerSid;
        JuliusDecisionCallTier tier = JuliusScoringEngine.ClassifyTriggerTier(plan.TriggerReason);
        var callCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        lock (_decisionCallControlLock)
        {
            if (_activeDecisionCallCts is not null)
            {
                try
                {
                    _activeDecisionCallCts.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }
            }

            _activeDecisionCallCts = callCts;
            _activeDecisionCallTier = tier;
        }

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

                                ServiceResolvedHostProxy resolvedProxy = _hostProxyResolver is not null
                                    ? await _hostProxyResolver
                                        .ResolveForModelProfileAsync(capturedOwnerSid, profile, ct)
                                        .ConfigureAwait(false)
                                    : ServiceResolvedHostProxy.Direct;

                                return await _protocolClients
                                    .QueryDecisionAsync(
                                        profile,
                                        plan.ZeroGuestStringPrompt,
                                        resolvedProxy.ProxyUri is null ? null : HostProxyPolicy.NormalizeForStorage(resolvedProxy.ProxyUri),
                                        resolvedProxy.AllowPrivateLanProxy,
                                        capturedOwnerSid,
                                        ct)
                                    .ConfigureAwait(false);
                            },
                            callCts.Token)
                        .ConfigureAwait(false);

                    if (answer is not null && !callCts.IsCancellationRequested)
                    {
                        Interlocked.Exchange(ref _consecutiveDecisionFailures, 0);
                        Volatile.Write(ref _decisionCircuitOpenUntilTimestamp, 0L);

                        await applyBackfillAsync(
                            plan.BootSeq,
                            plan.TargetSliceIndex,
                            plan.PreviousScoreBeforeTarget,
                            answer,
                            callCts.Token).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested || callCts.IsCancellationRequested)
                {
                    // Expected during stop, shutdown, or Tier-1 preemption.
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    int failures = Interlocked.Increment(ref _consecutiveDecisionFailures);
                    if (failures >= DecisionCircuitBreakerFailureThreshold)
                    {
                        long cooldownTicks = (long)(s_decisionCircuitBreakerCooldown.TotalSeconds * Stopwatch.Frequency);
                        Volatile.Write(ref _decisionCircuitOpenUntilTimestamp, _timestampProvider() + cooldownTicks);
                    }

                    string safeReason = DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message, maxLength: 240);
                    LogAsyncDecisionModelFailed(_logger, _sandboxId, plan.TargetSliceIndex, safeReason);
                }
                finally
                {
                    lock (_decisionCallControlLock)
                    {
                        if (ReferenceEquals(_activeDecisionCallCts, callCts))
                        {
                            _activeDecisionCallCts = null;
                            _decisionCallInFlight = 0;
                        }
                    }

                    callCts.Dispose();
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

                        ServiceResolvedHostProxy resolvedProxy = _hostProxyResolver is not null
                            ? await _hostProxyResolver
                                .ResolveForModelProfileAsync(_ownerSid, profile, ct)
                                .ConfigureAwait(false)
                            : ServiceResolvedHostProxy.Direct;

                        return await _protocolClients
                            .QueryDecisionAsync(
                                profile,
                                plan.ZeroGuestStringPrompt,
                                resolvedProxy.ProxyUri is null ? null : HostProxyPolicy.NormalizeForStorage(resolvedProxy.ProxyUri),
                                resolvedProxy.AllowPrivateLanProxy,
                                _ownerSid,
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
        double? preTargetLowestElapsedSec = null,
        AsyncDecisionDispatchPlan? completedPlan = null)
    {
        ArgumentNullException.ThrowIfNull(modelAnswer);

        if (bootSeq != _bootSeq
            || (_finalized && !isFinalEvaluationBackfill)
            || (!isFinalEvaluationBackfill
                && _juliusState.LastModelSliceIndex.HasValue
                && targetSliceIndex < _juliusState.LastModelSliceIndex.Value))
        {
            return null;
        }

        if (completedPlan is not null)
        {
            _lastModelSessionFindingCount = Math.Max(_lastModelSessionFindingCount, completedPlan.SessionFindingCount);
            _lastModelSessionProcessCount = Math.Max(_lastModelSessionProcessCount, completedPlan.SessionProcessCount);
            _lastModelSessionFileMutationCount = Math.Max(_lastModelSessionFileMutationCount, completedPlan.SessionFileMutationCount);
            _lastModelSessionPersistenceCount = Math.Max(_lastModelSessionPersistenceCount, completedPlan.SessionRegistryPersistenceCount);
            _lastModelSessionNetworkCount = Math.Max(_lastModelSessionNetworkCount, completedPlan.SessionNetworkExternalCount);
            _lastModelSessionApiSuspiciousCount = Math.Max(_lastModelSessionApiSuspiciousCount, completedPlan.SessionApiSuspiciousCount);
            _lastModelSessionBlockedNetCount = Math.Max(_lastModelSessionBlockedNetCount, completedPlan.SessionBlockedNetworkCount);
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
        bool? effectivePreIrreversibleRedPeakHit = targetSliceIndex <= 0 ? false : null;
        if (!effectivePreLowest.HasValue || !effectivePreIrreversibleRedPeakHit.HasValue)
        {
            if (targetSliceIndex <= 0)
            {
                effectivePreLowest ??= 100;
                effectivePreLowestElapsed ??= 0.0;
                effectivePreIrreversibleRedPeakHit = false;
            }
            else if (_backfillHistory.Count > 0 && _backfillHistory[0].SliceIndex == 0)
            {
                int minScore = 100;
                double minElapsed = 0.0;
                bool preRedPeak = false;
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

                    if (rec.OriginalSlice.SafetyScore < JuliusScoringEngine.SuspiciousThreshold
                        && rec.HadSpecificApiOrHostSuspicious)
                    {
                        preRedPeak = true;
                    }
                }

                if (!effectivePreLowest.HasValue)
                {
                    effectivePreLowest = minScore;
                    effectivePreLowestElapsed = minElapsed;
                }

                effectivePreIrreversibleRedPeakHit ??= preRedPeak;
            }
        }

        JuliusBackfillResult backfill = JuliusScoringEngine.ApplyAsyncModelBackfill(
            _juliusState,
            targetSliceIndex,
            modelAnswer,
            trailing,
            previousScoreBeforeTarget,
            effectivePreLowest,
            effectivePreLowestElapsed,
            effectivePreIrreversibleRedPeakHit);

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
            IReadOnlyList<NeroStaticProfileHighlight> staticProfiles = GetStaticProfileHighlights();
            IReadOnlyList<string>? effectiveMappedPrefixes = mappedHostPathPrefixes ?? _mappedHostPathPrefixes;

            // Phase 2: Resolve credentials EXCLUSIVELY from sandbox.OwnerSid's vault and execute LLM I/O
            // with zero SQLite locks or DB leases held.
            string? effectiveOwnerSid = !string.IsNullOrWhiteSpace(_ownerSid) ? _ownerSid : snapshot.Value.DbOwnerSid;
            NeroReportOutput output = await _modelVaultStore
                .ExecuteWithOwnerAnalysisProfileAsync(
                    effectiveOwnerSid,
                    modelProfileIdOverride,
                    async (analysisProfile, prefs, ct) =>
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
                            MappedHostPathPrefixes: effectiveMappedPrefixes,
                            StaticProfiles: staticProfiles.Count > 0 ? staticProfiles : null);

                        ServiceResolvedHostProxy resolvedProxy = ServiceResolvedHostProxy.Direct;
                        if (analysisProfile is not null
                            && analysisProfile.Protocol != ModelProtocolKind.BuiltinOffline
                            && _hostProxyResolver is not null)
                        {
                            try
                            {
                                resolvedProxy = await _hostProxyResolver
                                    .ResolveForModelProfileAsync(effectiveOwnerSid, analysisProfile, ct)
                                    .ConfigureAwait(false);
                            }
                            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
                            {
                                return NeroReportEngine.BuildDeterministicFallbackReport(
                                    neroInput,
                                    fallbackReason: DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message, maxLength: 280),
                                    modelDisplayName: analysisProfile.DisplayName,
                                    modelProfileId: analysisProfile.ProfileId);
                            }
                        }

                        return await _neroReportEngine.GenerateReportAsync(
                            neroInput,
                            analysisProfile,
                            resolvedProxy.ProxyUri is null ? null : HostProxyPolicy.NormalizeForStorage(resolvedProxy.ProxyUri),
                            resolvedProxy.AllowPrivateLanProxy,
                            effectiveOwnerSid,
                            ct).ConfigureAwait(false);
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
        List<SignatureAnomalyDescriptor>? signatureAnomalies = null,
        bool apiRecordsDeclined = false,
        bool releaseAllHeldMatches = false)
    {
        // Index incoming events into the bounded 512-entry raw-event ring, 256-entry process.start ring,
        // and session-cumulative Zone 2 ACTIVITY buckets before evaluating rules so single-event AND
        // cross-batch OpenHit.ActivitySequences evidence resolves lazily in O(1) without regex work on
        // non-matching events.
        Dictionary<(bool IsSignal, long Sequence), OpenEvent>? batchEventsBySeq = null;
        Dictionary<(string EventName, int Pid), OpenEvent>? batchZeroSeqEvents = null;
        HashSet<long>? unbackedApiSequences = null;
        IndexBatchEventsForEvidenceAndZone2(
            events,
            ref batchEventsBySeq,
            ref batchZeroSeqEvents,
            ref unbackedApiSequences);

        AstaBatchEvaluationResult evalResult = _evaluator.EvaluateBatch(events, preBatchGaps, apiRecordsDeclined);

        var updatedFindingsById = new Dictionary<string, DetectionFindingDto>(StringComparer.Ordinal);
        var dirtyRollupKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var matchedHostSignalRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool anyHostSignalMatched = false;

        // 1. Convert Asta OpenMatches -> DetectionFindingDto + JuliusFindingInput + ProcessSignalRollup.
        //    Matches held from earlier batches come first so that findings keep their time order.
        var matchSink = new MatchReportSink(updatedFindingsById, dirtyRollupKeys);
        ReleaseHeldMatches(isFinalEvaluation || releaseAllHeldMatches, matchSink);
        List<OpenMatch>? conditionalMatches = null;
        for (int i = 0; i < evalResult.Matches.Count; i++)
        {
            OpenMatch match = evalResult.Matches[i];
            if (match.Hit.IsConditional)
            {
                (conditionalMatches ??= []).Add(match);
                continue;
            }

            if (string.Equals(match.Hit.Event, "host.signal", StringComparison.Ordinal))
            {
                anyHostSignalMatched = true;
                matchedHostSignalRuleIds.Add(match.RuleId);
            }

            HandleMatch(
                match,
                IsMatchUnbackedApiCaller(match, unbackedApiSequences),
                canWait: !isFinalEvaluation,
                batchEventsBySeq,
                batchZeroSeqEvents,
                matchSink);
        }

        SettleConditionalMatches(
            conditionalMatches,
            unbackedApiSequences,
            canWait: !isFinalEvaluation && !releaseAllHeldMatches,
            batchEventsBySeq,
            matchSink);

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
                    effectiveIsStrong,
                    benignContext: catalogEntry?.BenignContext,
                    maliciousContext: catalogEntry?.MaliciousContext);
                updatedFindingsById[dto.FindingId] = dto;
                _pendingNewFindingOccurrences++;

                ProcessTrustSnapshot? sigTrust = sig.ProcessId > 0
                    ? _processTrustTable.TryGetProcessTrust(sig.ProcessId, sig.ProcessStartKey)
                    : null;
                JuliusFindingInput juliusInput = BuildJuliusFindingInputFromCatalog(
                    ruleId: sig.RuleId,
                    groupKey: sig.GroupKey,
                    executionTreeGroup: sig.ExecutionTreeGroup,
                    coreLayer: CoreAstaRuleLayer.ApiHook,
                    severity: sig.Severity,
                    trustLevel: TelemetryTrustLevel.GuestReported,
                    occurrences: 1,
                    isCrossProcess: true,
                    title: sig.Title,
                    entry: catalogEntry,
                    fallbackAttckIds: sig.AttckIds,
                    fallbackMaliciousAxes: sig.MaliciousAxes,
                    fallbackIsStrong: sig.IsStrong,
                    fallbackCeiling30: false);
                juliusInput = juliusInput with
                {
                    StaticCorroborationLift = ComputeStaticCorroborationLift(sigTrust, juliusInput),
                    IsRedline = true,
                    IsBrowserActor = IsBrowserActorProcess(sig.LeadActor, sigTrust),
                    IsMixedTrustActor = sigTrust?.IsMixedTrustLineage ?? false,
                    IsUntrustedOrLolBinActor = sigTrust is null
                        ? TrustDampingPolicy.IsLolBin(sig.LeadActor)
                        : (sigTrust.IsLolBin || !sigTrust.SignatureValid),
                };
                _pendingSliceFindings.Add(juliusInput);
                TrackSessionFinding(findingId, juliusInput, dto.Occurrences, sig.ProcessId, sig.ProcessStartKey);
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
                _pendingNewFindingOccurrences++;

                bool isTamper = string.Equals(candidate.Signal.Category, "Tamper", StringComparison.OrdinalIgnoreCase);
                var juliusInput = new JuliusFindingInput(
                    RuleId: direct.RuleId,
                    GroupKey: direct.GroupKey,
                    ExecutionTreeGroup: direct.ExecutionTreeGroup,
                    Layer: direct.Layer,
                    Severity: direct.Severity,
                    TrustLevel: TelemetryTrustLevel.HostVerified,
                    Occurrences: 1,
                    IsStrong: true,
                    IsIrreversibleCeiling30: isTamper,
                    Title: direct.Title,
                    PrimaryTactic: isTamper ? "Defense Evasion" : "Command and Control",
                    RuleRole: "Observation",
                    IsRedline: true,
                    PackId: direct.PackId);
                _pendingSliceFindings.Add(juliusInput);
                TrackSessionFinding(merged.FindingId, juliusInput, merged.Occurrences);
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
                    _pendingGapReason = DescribeRuleStateGap(evalResult.GapCauses);
                }
            }
        }

        // A slice flush below starts a new pending slice, but this batch still reports its gap.
        bool hasCoverageGap = _pendingIsPartial;
        string? coverageGapReason = _pendingGapReason;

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
        double activeDeltaSinceLastSlice = ComputeActiveDeltaSinceLastSlice(nowMonoTimestamp);
        if (!_lastActiveSliceTimestamp.HasValue && hasActivityInBatch)
        {
            _lastActiveSliceTimestamp = nowMonoTimestamp;
        }

        bool hasPendingWork = JuliusScoringEngine.HasActivityFinding(_pendingSliceFindings)
            || _pendingProcessCount > 0
            || _pendingFileMutationCount > 0
            || _pendingRegistryPersistenceCount > 0
            || _pendingNetworkExternalCount > 0
            || _pendingBlockedNetworkCount > 0
            || _pendingApiSuspiciousCount > 0
            || _pendingSignalHighCriticalCount > 0
            || _pendingHasHostVerifiedTamper
            || _pendingHostEgressSubstantive
            || HasPendingSemanticDeltaActivity()
            || isFinalEvaluation;

        bool earlyBaselineDue = IsEarlyBaselineSubstantiveFlushDue(activeDeltaSinceLastSlice);

        bool shouldFlushSlice = hasPendingWork
            && (forceFlushSlice
                || isFinalEvaluation
                || anyHostSignalMatched
                || earlyBaselineDue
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
            bool prevHasCompletedEarlyBaseline = _juliusState.HasCompletedEarlyBaseline;
            int prevSemanticMilestoneStreak = _juliusState.SemanticMilestoneStreak;
            double? prevLastSemanticMilestoneElapsedSec = _juliusState.LastSemanticMilestoneElapsedSec;
            double? prevLastDecisionRequestElapsedSec = _juliusState.LastDecisionRequestElapsedSec;

            DateTimeOffset sliceStart = _pendingSliceStartUtc ?? batchTimestampUtc;
            DateTimeOffset sliceEnd = _pendingSliceEndUtc ?? batchTimestampUtc;
            if (sliceEnd < sliceStart)
            {
                sliceEnd = sliceStart;
            }

            // Check active remote decision profile and StrictRedaction BEFORE building Zone 2 or prompt.
            (ModelProfileSummaryDto? activeProfile, UserAiPreferences ownerPrefs) =
                _modelVaultStore.GetActiveDecisionMetadata(_ownerSid);
            bool strictRedaction = ownerPrefs.StrictRedaction;

            IReadOnlyList<StaticCapabilityProfile> staticProfiles =
                _processTrustTable.GetStaticCapabilityProfiles(maxCount: 8);
            JuliusSemanticDeltaSummary semanticDelta = BuildPendingSemanticDeltaSummary(sliceEnd);

            var sliceInput = new JuliusSliceInput(
                SliceIndex: sliceIndex,
                StartUtc: sliceStart,
                EndUtc: sliceEnd,
                ActiveDeltaSeconds: activeDeltaSinceLastSlice,
                IsActiveSlice: hasPendingWork,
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
                ProcessContexts: BuildJuliusProcessContexts(),
                UntrustedContext: null,
                SemanticDelta: semanticDelta,
                StaticIntentProfiles: staticProfiles.Count > 0 ? staticProfiles : null,
                HostEgressTotalBytes: _hostEgressTotalBytes,
                HostEgressDeltaBytes: _pendingHostEgressDeltaBytes,
                StrictRedaction: strictRedaction,
                HasActiveTrackedUserWorkload: HasActiveTrackedUserWorkloadAt(sliceEnd));

            JuliusDecisionResult decision = JuliusScoringEngine.EvaluateSlice(
                _juliusState,
                sliceInput,
                modelAnswer: null,
                decisionCallBudget: JuliusScoringEngine.DefaultDecisionCallBudget);

            JuliusStateSnapshot finalState = decision.State;
            DetectionSliceDto finalSlice = decision.Slice;
            bool triggeredFirstCriticalBypass = finalState.HasUsedFirstCriticalBypass && !prevHasUsedFirstCriticalBypass;

            // Defer advancing cadence/throttle latches until TryReserveDecisionDispatch confirms
            // an active remote profile and free dispatch slot.
            if (decision.ShouldInvokeDecisionModel)
            {
                finalState = finalState with
                {
                    LastDecisionRequestElapsedSec = prevLastDecisionRequestElapsedSec,
                    HasUsedFirstCriticalBypass = prevHasUsedFirstCriticalBypass,
                    HasCompletedEarlyBaseline = prevHasCompletedEarlyBaseline,
                    SemanticMilestoneStreak = prevSemanticMilestoneStreak,
                    LastSemanticMilestoneElapsedSec = prevLastSemanticMilestoneElapsedSec,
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
            bool sliceHadNewSuspiciousFinding = decision.HasNewSuspiciousFinding;
            bool sliceHadSemanticMilestone = _pendingNewUntrustedOrLolBinProcesses > 0
                || _pendingNewPersistenceWrites > 0
                || _pendingNewScriptOrAmsiEvents > 0
                || _pendingNewNonBrowserExternalEndpoints > 0
                || _pendingNewBlockedNetworkEvents > 0;
            _backfillHistory.Add(new JuliusBackfillSliceRecord(
                SliceIndex: sliceIndex,
                DeterministicScore: decision.DeterministicScore,
                HardCeiling: finalState.HardCeiling,
                IsCriticalPartial: _pendingIsCriticalPartial,
                HadAnyAstaSuspicious: hadAnyAstaSusp,
                HadSpecificApiOrHostSuspicious: finalState.HasSpecificOrApiOrHostSuspiciousHit,
                OriginalSlice: finalSlice,
                IsFinalEvaluation: isFinalEvaluation,
                ActivePrimaryMaliciousAxes: JuliusScoringEngine.CountActivePrimaryMaliciousAxes(finalState.PrimaryMaliciousAxisRisk),
                WorstClusterId: finalState.WorstClusterId,
                HadStrongSpecificApiOrHost: finalState.HadStrongSpecificApiOrHost,
                HadCriticalSpecificOrHost: finalState.HadCriticalSpecificOrHost,
                NonQuietSliceCount: finalState.NonQuietSliceCount,
                HasNewSuspiciousFinding: sliceHadNewSuspiciousFinding,
                HasSemanticMilestone: sliceHadSemanticMilestone));
            if (_backfillHistory.Count > MaxRetainedBackfillSlices)
            {
                _backfillHistory.RemoveRange(0, _backfillHistory.Count - MaxRetainedBackfillSlices);
            }

            _sessionProcessCount = checked(_sessionProcessCount + _pendingProcessCount);
            _sessionFileMutationCount = checked(_sessionFileMutationCount + _pendingFileMutationCount);
            _sessionRegistryPersistenceCount = checked(_sessionRegistryPersistenceCount + _pendingRegistryPersistenceCount);
            _sessionNetworkExternalCount = checked(_sessionNetworkExternalCount + _pendingNetworkExternalCount);
            _sessionBlockedNetworkCount = checked(_sessionBlockedNetworkCount + _pendingBlockedNetworkCount);
            _sessionApiSuspiciousCount = checked(_sessionApiSuspiciousCount + _pendingApiSuspiciousCount);
            _sessionSignalHighCriticalCount = checked(_sessionSignalHighCriticalCount + _pendingSignalHighCriticalCount);

            if (decision.ShouldInvokeDecisionModel
                && !string.IsNullOrWhiteSpace(decision.ModelTriggerReason)
                && activeProfile is not null)
            {
                JuliusUntrustedContextDigest? untrustedContext = strictRedaction
                    ? null
                    : BuildZone2UntrustedContextDigest(finalState.WorstClusterId);
                int currentRuleCount = _sessionJuliusFindings.Count;
                JuliusSliceInput promptInput = sliceInput with
                {
                    ProcessCount = _sessionProcessCount,
                    FileMutationCount = _sessionFileMutationCount,
                    RegistryPersistenceCount = _sessionRegistryPersistenceCount,
                    NetworkExternalCount = _sessionNetworkExternalCount,
                    BlockedNetworkCount = _sessionBlockedNetworkCount,
                    ApiSuspiciousCount = _sessionApiSuspiciousCount,
                    SignalHighCriticalCount = _sessionSignalHighCriticalCount,
                    UntrustedContext = untrustedContext,
                    StrictRedaction = strictRedaction,
                    DeltaNewRulesSinceLastModel = Math.Max(0, currentRuleCount - _lastModelSessionFindingCount),
                    DeltaProcSinceLastModel = Math.Max(0, _sessionProcessCount - _lastModelSessionProcessCount),
                    DeltaFileSinceLastModel = Math.Max(0, _sessionFileMutationCount - _lastModelSessionFileMutationCount),
                    DeltaPersistSinceLastModel = Math.Max(0, _sessionRegistryPersistenceCount - _lastModelSessionPersistenceCount),
                    DeltaNetSinceLastModel = Math.Max(0, _sessionNetworkExternalCount - _lastModelSessionNetworkCount),
                    DeltaApiSuspSinceLastModel = Math.Max(0, _sessionApiSuspiciousCount - _lastModelSessionApiSuspiciousCount),
                    DeltaBlockedNetSinceLastModel = Math.Max(0, _sessionBlockedNetworkCount - _lastModelSessionBlockedNetCount),
                };
                string prompt = JuliusScoringEngine.BuildDecisionInputV2(
                    finalState,
                    promptInput,
                    BuildPromptFindings(),
                    _mappedHostPathPrefixes);
                asyncPlan = new AsyncDecisionDispatchPlan(
                    BootSeq: _bootSeq,
                    TargetSliceIndex: sliceIndex,
                    PreviousScoreBeforeTarget: prevScore,
                    ZeroGuestStringPrompt: prompt,
                    TriggerReason: decision.ModelTriggerReason,
                    IsFinalEvaluation: isFinalEvaluation,
                    TriggeredFirstCriticalBypass: triggeredFirstCriticalBypass,
                    SessionFindingCount: currentRuleCount,
                    SessionProcessCount: _sessionProcessCount,
                    SessionFileMutationCount: _sessionFileMutationCount,
                    SessionRegistryPersistenceCount: _sessionRegistryPersistenceCount,
                    SessionNetworkExternalCount: _sessionNetworkExternalCount,
                    SessionApiSuspiciousCount: _sessionApiSuspiciousCount,
                    SessionBlockedNetworkCount: _sessionBlockedNetworkCount);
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

        IReadOnlyList<StaticProfileDbRecord>? dirtyStaticProfiles = BuildDirtyStaticProfiles(batchTimestampUtc);

        return new DetectionBatchOutput(
            BootSeq: _bootSeq,
            DirtyProcessMarkers: dirtyMarkers,
            Findings: updatedFindings,
            Slice: emittedSlice,
            UpdatedState: updatedState,
            ProcessRollups: rollupRecords,
            HasCoverageGap: hasCoverageGap,
            CoverageGapReason: coverageGapReason,
            AsyncDecisionPlan: asyncPlan,
            StaticProfiles: dirtyStaticProfiles);
    }

    private static string DescribeRuleStateGap(OpenGapCauses causes)
    {
        const OpenGapCauses Limits = OpenGapCauses.WindowLimit
            | OpenGapCauses.ProcessLimit
            | OpenGapCauses.SequenceLimit
            | OpenGapCauses.ActivityLimit
            | OpenGapCauses.ProcessGraphLimit
            | OpenGapCauses.FileRateLimit
            | OpenGapCauses.SearchLimit;
        if (causes == OpenGapCauses.DeclinedTelemetry)
        {
            return "The guest declined API records under load that an imported rule may read.";
        }

        OpenGapCauses reached = causes & Limits;
        return reached != OpenGapCauses.None
            ? $"Rule evaluation capacity limit reached during capture ({reached})."
            : $"Rule evaluation could not place some records during capture ({causes}).";
    }

    private readonly record struct MatchReportSink(
        Dictionary<string, DetectionFindingDto> UpdatedFindingsById,
        HashSet<string> DirtyRollupKeys);

    private void ReportMatch(
        OpenMatch match,
        bool isUnbackedApiCaller,
        Dictionary<(bool IsSignal, long Sequence), OpenEvent>? batchEventsBySeq,
        Dictionary<(string EventName, int Pid), OpenEvent>? batchZeroSeqEvents,
        MatchReportSink sink,
        ulong processStartKey = 0,
        ActorExemption? exemption = null)
    {
        if (exemption is not null)
        {
            ReportExplainedMatch(match, exemption, batchEventsBySeq, sink, processStartKey);
            return;
        }

        CoreAstaRuleLayer coreLayer = MapLayer(match.Layer);
        TelemetryTrustLevel trustLevel = coreLayer == CoreAstaRuleLayer.Custom
            ? TelemetryTrustLevel.GuestReported
            : (match.TrustLevel == EventTrustLevel.HostVerified
                ? TelemetryTrustLevel.HostVerified
                : TelemetryTrustLevel.GuestReported);
        TelemetrySignalSeverity severity = MapMatchSeverity(match, trustLevel);

        bool isSuspiciousOrMalicious = severity >= TelemetrySignalSeverity.Medium
            && match.CatalogEntry.Role != RuleRole.Profile;

        IReadOnlyList<ulong>? multiKeys = match.Hit.GraphProcessStartKeys ?? match.Hit.ActivityProcessStartKeys;
        ProcessTreeResolution tree = _adapter.ResolveTreeGroup(
            match.ProcessId,
            processStartKey,
            match.TrustLevel,
            multiKeys,
            isSuspiciousOrMalicious: isSuspiciousOrMalicious,
            isUnbackedApiCaller: isUnbackedApiCaller,
            eventTimestampUtc: match.TimestampUtc);

        List<string>? evidenceSnippets = ResolveEvidenceSnippetsForMatch(
            match,
            tree.ResolvedStartKey,
            batchEventsBySeq,
            batchZeroSeqEvents);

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
            match.CatalogEntry.IsStrong,
            evidenceSummaries: evidenceSnippets,
            groupTitle: match.Hit.GroupTitle,
            benignContext: match.CatalogEntry.BenignContext,
            maliciousContext: match.CatalogEntry.MaliciousContext,
            packId: match.CatalogEntry.PackId);
        sink.UpdatedFindingsById[dto.FindingId] = dto;

        if (severity >= TelemetrySignalSeverity.Low)
        {
            _pendingNewFindingOccurrences++;
        }

        JuliusFindingInput juliusFinding = BuildJuliusFindingInputFromMatch(
            match,
            coreLayer,
            severity,
            trustLevel,
            tree);
        juliusFinding = EnrichJuliusFindingWithTrustAndStaticIntent(
            match,
            coreLayer,
            severity,
            trustLevel,
            tree,
            juliusFinding);

        // The radar counts a description once per process tree, and descriptions alone never complete a slice, so
        // repeats would only pile up.
        bool isRepeat = s_ruleIdsCountedOncePerProcess.Contains(match.RuleId)
            && !_countedOnce.Add((match.RuleId, match.ProcessId, tree.ResolvedStartKey));
        if (!isRepeat && (!JuliusScoringEngine.IsDescriptorFinding(juliusFinding) || IsNewProfileFinding(juliusFinding)))
        {
            _pendingSliceFindings.Add(juliusFinding);
        }

        TrackSessionFinding(findingId, juliusFinding, dto.Occurrences, match.ProcessId, tree.ResolvedStartKey);

        TrackBenignFeatures(match.CatalogEntry);

        if (severity is TelemetrySignalSeverity.High or TelemetrySignalSeverity.Critical
            || match.CatalogEntry.HardCeilingCap < RuleCatalogMetadata.NoHardCeiling)
        {
            _pendingHasHighSeverityHit = true;
        }

        if (tree.InstanceKey is not null && severity >= TelemetrySignalSeverity.Low)
        {
            RecordProcessRollup(tree.InstanceKey, severity, match.GroupKey, sink.DirtyRollupKeys);
        }
    }

    private void UpdatePendingCountersFromGuestBatch(GuestTelemetryBatch batch)
    {
        if (batch.Processes is { Count: > 0 } procs)
        {
            _pendingProcessCount += procs.Count;
            for (int i = 0; i < procs.Count; i++)
            {
                TelemetryProcessRecord proc = procs[i];
                TrackWorkloadLifetime(proc);
                string imgName = TrustDampingPolicy.ExtractFileName(proc.ImagePath ?? proc.ImageName);
                ProcessTrustSnapshot? trust = proc.ProcessId > 0
                    ? _processTrustTable.TryGetProcessTrust(proc.ProcessId, proc.ProcessStartKey)
                    : null;
                bool isVerifiedBrowser = IsBrowserActorProcess(imgName, trust);
                if (!isVerifiedBrowser)
                {
                    _pendingNewNonBrowserProcesses++;
                }

                // Separate bare Unsigned process launches (wait for 5.0s baseline) from high-risk
                // LOLBin / MixedTrust / tampered / revoked / untrusted-root launches (1.5s milestone).
                bool isHighRiskActor = TrustDampingPolicy.IsLolBin(imgName)
                    || (trust is not null
                        && (trust.IsLolBin
                            || trust.IsMixedTrustLineage
                            || trust.Anomalies != HostAuthenticodeAnomalies.None
                            || trust.TrustTier is ImageSignatureTrustTier.UntrustedRoot
                                or ImageSignatureTrustTier.Tampered
                                or ImageSignatureTrustTier.Revoked));
                if (isHighRiskActor)
                {
                    _pendingNewUntrustedOrLolBinProcesses++;
                }
                else if (trust is { TrustTier: ImageSignatureTrustTier.Unsigned })
                {
                    _pendingNewUnsignedOnlyProcesses++;
                }
            }
        }

        if (batch.Files is { Count: > 0 } files)
        {
            for (int i = 0; i < files.Count; i++)
            {
                TelemetryFileEvent f = files[i];
                if (string.Equals(f.Action, "Read", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(f.Action, "Closed", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                _pendingFileMutationCount++;
                if (!IsBrowserOrTempCachePath(f.Path))
                {
                    _pendingNewNonCacheFileMutations++;
                }

                string ext = Path.GetExtension(f.Path ?? string.Empty);
                if (ext.Length > 0 && s_executableDropExtensions.Contains(ext))
                {
                    _pendingNewExecutableDrops++;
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
                    _pendingNewPersistenceWrites++;
                }
            }
        }

        if (batch.Network is { Count: > 0 } net)
        {
            for (int i = 0; i < net.Count; i++)
            {
                TelemetryNetworkEvent n = net[i];
                if (n.IsBlocked)
                {
                    _pendingBlockedNetworkCount++;
                    _pendingNewBlockedNetworkEvents++;
                }
                else
                {
                    _pendingNetworkExternalCount++;
                    ProcessTrustSnapshot? netProcTrust = n.ProcessId > 0
                        ? _processTrustTable.TryGetProcessTrust(n.ProcessId, n.ProcessStartKey)
                        : null;
                    if (!IsBrowserActorProcess(n.ProcessName, netProcTrust))
                    {
                        _pendingNewNonBrowserExternalEndpoints++;
                    }
                }
            }
        }

        if (batch.ApiEvents is { Count: > 0 } apis)
        {
            for (int i = 0; i < apis.Count; i++)
            {
                if (apis[i].CallerTrustTier >= 2u || (apis[i].Flags & TelemetryApiEventFlags.Suspicious) != 0u)
                {
                    _pendingApiSuspiciousCount++;
                    _pendingNewApiSuspiciousEvents++;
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

        if (batch.StructuredEtwEvents is { Count: > 0 } structuredEtw)
        {
            for (int i = 0; i < structuredEtw.Count; i++)
            {
                TelemetryStructuredEtwEvent etw = structuredEtw[i];
                if (etw.Kind is TelemetryStructuredEtwKind.ServiceEvent
                    or TelemetryStructuredEtwKind.TaskEvent
                    or TelemetryStructuredEtwKind.WmiSubscription
                    or TelemetryStructuredEtwKind.BitsNotify)
                {
                    _pendingNewPersistenceWrites++;
                }
                else if (etw.Kind == TelemetryStructuredEtwKind.BitsTransfer)
                {
                    _pendingNewExecutableDrops++;
                    _pendingNewNonBrowserExternalEndpoints++;
                }
            }
        }

        if (batch.ScriptBlobs is { Count: > 0 } scriptBlobs)
        {
            _pendingNewScriptOrAmsiEvents += scriptBlobs.Count;
            for (int i = 0; i < scriptBlobs.Count; i++)
            {
                IReadOnlyList<string> tokens = DetectionEventAdapter.ExtractScriptZone2Tokens(scriptBlobs[i].Content);
                for (int t = 0; t < tokens.Count; t++)
                {
                    string safeToken = TelemetryContextRedactor.SanitizeUrlOrEndpointPrivateAndImdsHosts(tokens[t]);
                    AddBoundedUniqueZone2Item(_zone2ScriptTokens, safeToken, maxChars: 120);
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
        bool isStrong,
        IReadOnlyList<string>? evidenceSummaries = null,
        string? groupTitle = null,
        string? benignContext = null,
        string? maliciousContext = null,
        string? packId = null)
    {
        DateTimeOffset normalizedTs = timestampUtc == default ? DateTimeOffset.UtcNow : timestampUtc.ToUniversalTime();
        string resolvedPackId = SandboxTelemetryDatabase.ResolveCanonicalPackIdForDto(ruleId, layer, packId);
        if (_sessionFindings.TryGetValue(findingId, out DetectionFindingDto? existing))
        {
            // A redline keeps its name: after a restart the rule ID alone says that this finding is one.
            bool promotePresentation = severity > existing.Severity
                || (severity == existing.Severity
                    && (IsRedlineRule(layer, ruleId) || !IsRedlineRule(existing.Layer, existing.RuleId)));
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
                EvidenceSummaries = MergeEvidenceSummaries(existing.EvidenceSummaries, evidenceSummaries),
                GroupTitle = !string.IsNullOrWhiteSpace(groupTitle) ? groupTitle : existing.GroupTitle,
                BenignContext = !string.IsNullOrWhiteSpace(benignContext) ? benignContext : existing.BenignContext,
                MaliciousContext = !string.IsNullOrWhiteSpace(maliciousContext) ? maliciousContext : existing.MaliciousContext,
                PackId = promotePresentation ? resolvedPackId : (existing.PackId ?? resolvedPackId),
            };
            _sessionFindings[findingId] = updated;
            return updated;
        }

        IReadOnlyList<string>? boundedEvidence = evidenceSummaries is { Count: > 0 }
            ? MergeEvidenceSummaries(null, evidenceSummaries)
            : null;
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
            IsStrong: isStrong,
            EvidenceSummaries: boundedEvidence,
            GroupTitle: groupTitle,
            BenignContext: benignContext,
            MaliciousContext: maliciousContext,
            PackId: resolvedPackId);
        if (_sessionFindings.Count >= MaxSessionFindings)
        {
            EvictLowestPrioritySessionFinding();
        }

        _sessionFindings[findingId] = created;
        return created;
    }

    private void EvictLowestPrioritySessionFinding()
    {
        string? victimId = null;
        TelemetrySignalSeverity victimSeverity = TelemetrySignalSeverity.Critical;
        bool victimHostVerified = true;
        DateTimeOffset victimLastUtc = DateTimeOffset.MaxValue;

        foreach (KeyValuePair<string, DetectionFindingDto> pair in _sessionFindings)
        {
            DetectionFindingDto candidate = pair.Value;
            bool candHostVerified = candidate.TrustLevel == TelemetryTrustLevel.HostVerified;

            bool isBetterVictim = victimId is null
                || (victimHostVerified && !candHostVerified)
                || (victimHostVerified == candHostVerified && candidate.Severity < victimSeverity)
                || (victimHostVerified == candHostVerified
                    && candidate.Severity == victimSeverity
                    && candidate.LastUtc < victimLastUtc);
            if (isBetterVictim)
            {
                victimId = pair.Key;
                victimSeverity = candidate.Severity;
                victimHostVerified = candHostVerified;
                victimLastUtc = candidate.LastUtc;
            }
        }

        if (victimId is not null)
        {
            _ = _sessionFindings.Remove(victimId);
            _ = _sessionJuliusFindings.Remove(victimId);
        }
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

        // Check ALL matched rules' CoversHostSignals first so multiple host-integrity rules
        // covering the same signal code (e.g. ShellcodeStaticPrimitives) all suppress fallback duplicates.
        foreach (string matchedRuleId in matchedHostSignalRuleIds)
        {
            if (RuleCatalogMetadata.TryGet(matchedRuleId, out RuleCatalogEntry? entry)
                && entry?.CoversHostSignals is { Count: > 0 } covered)
            {
                for (int i = 0; i < covered.Count; i++)
                {
                    if (string.Equals(covered[i], mappedSignalCode, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
        }

        if (RuleCatalogMetadata.TryGetHostSignalRule(mappedSignalCode, out RuleCatalogEntry? expectedEntry)
            && expectedEntry is not null)
        {
            return matchedHostSignalRuleIds.Contains(expectedEntry.RuleId);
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
            IsStrong: true,
            PackId: BuiltInRulePackRegistry.HostIntegrityPackId);
    }

    private void TrackBenignFeatures(RuleCatalogEntry entry)
    {
        if (entry.Role == RuleRole.Descriptor)
        {
            return;
        }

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
            if (_processRollups.Count >= MaxProcessRollups)
            {
                EvictLowPriorityProcessRollups();
            }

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

    private void EvictLowPriorityProcessRollups()
    {
        const int BatchSize = 128;
        var candidates = new List<(string Key, TelemetrySignalSeverity Sev, int Count)>(_processRollups.Count);
        foreach (KeyValuePair<string, ProcessRollupAccumulator> pair in _processRollups)
        {
            candidates.Add((pair.Key, pair.Value.MaxSeverity, pair.Value.TotalCount));
        }

        candidates.Sort(static (a, b) =>
        {
            int sevCmp = a.Sev.CompareTo(b.Sev);
            return sevCmp != 0 ? sevCmp : a.Count.CompareTo(b.Count);
        });

        int toRemove = Math.Min(BatchSize, candidates.Count);
        for (int i = 0; i < toRemove; i++)
        {
            _ = _processRollups.Remove(candidates[i].Key);
        }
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
        _pendingNewUntrustedOrLolBinProcesses = 0;
        _pendingNewUnsignedOnlyProcesses = 0;
        _pendingNewNonBrowserProcesses = 0;
        _pendingNewExecutableDrops = 0;
        _pendingNewPersistenceWrites = 0;
        _pendingNewNonBrowserExternalEndpoints = 0;
        _pendingNewBlockedNetworkEvents = 0;
        _pendingNewScriptOrAmsiEvents = 0;
        _pendingNewApiSuspiciousEvents = 0;
        _pendingNewNonCacheFileMutations = 0;
        _pendingNewFindingOccurrences = 0;
        _pendingHostEgressDeltaBytes = 0L;
        _pendingHostEgressSubstantive = false;
        _pendingHasHostVerifiedTamper = false;
        _pendingHasHighSeverityHit = false;
        _pendingIsPartial = false;
        _pendingIsCriticalPartial = false;
        _pendingGapReason = null;
    }

    private double ComputeActiveDeltaSinceLastSlice(long nowMonoTimestamp)
    {
        if (!_lastActiveSliceTimestamp.HasValue)
        {
            return 0.0;
        }

        double rawDelta = Stopwatch.GetElapsedTime(_lastActiveSliceTimestamp.Value, nowMonoTimestamp).TotalSeconds;
        return double.IsFinite(rawDelta) ? Math.Clamp(rawDelta, 0.0, MaxActiveStepPerBatchSeconds) : 0.0;
    }

    private bool HasPendingSemanticDeltaActivity() =>
        _pendingNewUntrustedOrLolBinProcesses > 0
        || _pendingNewUnsignedOnlyProcesses > 0
        || _pendingNewNonBrowserProcesses > 0
        || _pendingNewExecutableDrops > 0
        || _pendingNewPersistenceWrites > 0
        || _pendingNewNonBrowserExternalEndpoints > 0
        || _pendingNewBlockedNetworkEvents > 0
        || _pendingNewScriptOrAmsiEvents > 0
        || _pendingNewApiSuspiciousEvents > 0
        || _pendingNewNonCacheFileMutations > 0
        || _pendingNewFindingOccurrences > 0;

    private bool IsEarlyBaselineSubstantiveFlushDue(double activeDeltaSinceLastSlice)
    {
        if (_juliusState.HasCompletedEarlyBaseline)
        {
            return false;
        }

        bool hasSubstantiveWork = JuliusScoringEngine.HasActivityFinding(_pendingSliceFindings)
            || _pendingApiSuspiciousCount > 0
            || _pendingRegistryPersistenceCount > 0
            || _pendingNetworkExternalCount > 0
            || _pendingBlockedNetworkCount > 0
            || _pendingHasHostVerifiedTamper
            || _pendingHostEgressSubstantive
            || _pendingNewUntrustedOrLolBinProcesses > 0
            || _pendingNewExecutableDrops > 0
            || _pendingNewPersistenceWrites > 0
            || _pendingNewNonBrowserExternalEndpoints > 0
            || _pendingNewScriptOrAmsiEvents > 0;
        if (!hasSubstantiveWork)
        {
            return false;
        }

        double projectedElapsed = _juliusState.ActiveElapsedSec + activeDeltaSinceLastSlice;
        return projectedElapsed >= EarlyBaselineFlushSeconds
            && (_nextSliceIndex == 0 || activeDeltaSinceLastSlice >= EarlyBaselineFlushSeconds);
    }

    private long PruneAndComputeHcnEgressRolling60s(DateTimeOffset nowUtc)
    {
        DateTimeOffset ts = nowUtc == default ? DateTimeOffset.UtcNow : nowUtc.ToUniversalTime();
        while (_hcnEgressWindow.Count > 0)
        {
            (DateTimeOffset oldestTs, long _) = _hcnEgressWindow.Peek();
            if ((ts - oldestTs) > s_hcnEgressRollingWindow || oldestTs > ts)
            {
                _ = _hcnEgressWindow.Dequeue();
            }
            else
            {
                break;
            }
        }

        long rolling60s = 0L;
        foreach ((DateTimeOffset _, long bytes) in _hcnEgressWindow)
        {
            rolling60s = checked(rolling60s + bytes);
        }

        _lastHcnEgressRolling60sBytes = rolling60s;
        return rolling60s;
    }

    private JuliusSemanticDeltaSummary BuildPendingSemanticDeltaSummary(DateTimeOffset nowUtc) =>
        new(
            NewUntrustedOrLolBinProcesses: _pendingNewUntrustedOrLolBinProcesses,
            NewNonBrowserProcesses: _pendingNewNonBrowserProcesses,
            NewExecutableDrops: _pendingNewExecutableDrops,
            NewPersistenceWrites: _pendingNewPersistenceWrites,
            NewNonBrowserExternalEndpoints: _pendingNewNonBrowserExternalEndpoints,
            NewBlockedNetworkEvents: _pendingNewBlockedNetworkEvents,
            NewScriptOrAmsiEvents: _pendingNewScriptOrAmsiEvents,
            NewApiSuspiciousEvents: _pendingNewApiSuspiciousEvents,
            NewNonCacheFileMutations: _pendingNewNonCacheFileMutations,
            NewFindingOccurrences: _pendingNewFindingOccurrences,
            HostEgressBytesInLast60s: PruneAndComputeHcnEgressRolling60s(nowUtc),
            NewUnsignedOnlyProcesses: _pendingNewUnsignedOnlyProcesses);

    private void TrackWorkloadLifetime(TelemetryProcessRecord proc)
    {
        if (proc.ProcessId <= 4)
        {
            return;
        }

        string leaf = TrustDampingPolicy.ExtractFileName(proc.ImagePath ?? proc.ImageName);
        if (string.Equals(leaf, "Sandvisor.GuestAgent.exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(leaf, "hev-socks5-tunnel.exe", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        bool isAlive = proc.IsAlive && !proc.ExitedAtUtc.HasValue;
        DateTimeOffset? exitUtc = proc.ExitedAtUtc?.ToUniversalTime();
        (int Pid, ulong StartKey) key = (proc.ProcessId, proc.ProcessStartKey);
        if (_trackedWorkloads.Count >= MaxTrackedWorkloads && !_trackedWorkloads.ContainsKey(key))
        {
            // Evict expired/oldest exited processes first, and only if still at hard capacity
            // evict a bounded batch of oldest live start keys so memory stays strictly O(1).
            PruneTrackedWorkloadsForCapacity(DateTimeOffset.UtcNow);
        }

        _trackedWorkloads[key] = new TrackedWorkloadLifetime(isAlive, exitUtc);
    }

    private void PruneTrackedWorkloadsForCapacity(DateTimeOffset nowUtc)
    {
        List<(int Pid, ulong StartKey)>? expiredExited = null;
        List<((int Pid, ulong StartKey) Key, DateTimeOffset ExitedAtUtc)>? recentExited = null;

        foreach (KeyValuePair<(int Pid, ulong StartKey), TrackedWorkloadLifetime> kv in _trackedWorkloads)
        {
            if (kv.Value.IsAlive)
            {
                continue;
            }

            DateTimeOffset exitedAt = kv.Value.ExitedAtUtc ?? DateTimeOffset.MinValue;
            if (nowUtc - exitedAt > s_recentWorkloadExitWindow)
            {
                expiredExited ??= [];
                expiredExited.Add(kv.Key);
            }
            else
            {
                recentExited ??= [];
                recentExited.Add((kv.Key, exitedAt));
            }
        }

        if (expiredExited is { Count: > 0 })
        {
            for (int i = 0; i < expiredExited.Count; i++)
            {
                _trackedWorkloads.Remove(expiredExited[i]);
            }

            if (_trackedWorkloads.Count < MaxTrackedWorkloads)
            {
                return;
            }
        }

        if (recentExited is { Count: > 0 })
        {
            recentExited.Sort(static (a, b) => a.ExitedAtUtc.CompareTo(b.ExitedAtUtc));
            int removeCount = Math.Min(TrackedWorkloadEvictBatch, recentExited.Count);
            for (int i = 0; i < removeCount; i++)
            {
                _trackedWorkloads.Remove(recentExited[i].Key);
            }

            if (_trackedWorkloads.Count < MaxTrackedWorkloads)
            {
                return;
            }
        }

        // All remaining entries are live: evict a bounded batch of the oldest live start keys
        // so sustained 1,024+ live-process fork storms cannot cause unbounded growth or O(N) churn.
        if (_trackedWorkloads.Count >= MaxTrackedWorkloads)
        {
            var liveKeys = new List<(int Pid, ulong StartKey)>(_trackedWorkloads.Count);
            foreach ((int Pid, ulong StartKey) k in _trackedWorkloads.Keys)
            {
                liveKeys.Add(k);
            }

            liveKeys.Sort(static (a, b) =>
            {
                int skCmp = a.StartKey.CompareTo(b.StartKey);
                return skCmp != 0 ? skCmp : a.Pid.CompareTo(b.Pid);
            });

            int removeCount = Math.Min(TrackedWorkloadEvictBatch, liveKeys.Count);
            for (int i = 0; i < removeCount; i++)
            {
                _trackedWorkloads.Remove(liveKeys[i]);
            }
        }
    }

    private bool HasActiveTrackedUserWorkloadAt(DateTimeOffset nowUtc)
    {
        if (_trackedWorkloads.Count == 0)
        {
            return false;
        }

        foreach (TrackedWorkloadLifetime life in _trackedWorkloads.Values)
        {
            if (life.IsAlive)
            {
                return true;
            }

            if (life.ExitedAtUtc.HasValue)
            {
                TimeSpan sinceExit = nowUtc - life.ExitedAtUtc.Value;
                if (sinceExit >= TimeSpan.FromSeconds(-5) && sinceExit <= s_recentWorkloadExitWindow)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private void IndexBatchEventsForEvidenceAndZone2(
        List<OpenEvent> events,
        ref Dictionary<(bool IsSignal, long Sequence), OpenEvent>? batchEventsBySeq,
        ref Dictionary<(string EventName, int Pid), OpenEvent>? batchZeroSeqEvents,
        ref HashSet<long>? unbackedApiSequences)
    {
        for (int i = 0; i < events.Count; i++)
        {
            OpenEvent ev = events[i];
            if (ev.Event == "api.call"
                && ev.Sequence > 0
                && ev.Fields.TryGetValue("trust", out string? trustToken)
                && string.Equals(trustToken, "other", StringComparison.Ordinal))
            {
                unbackedApiSequences ??= [];
                unbackedApiSequences.Add(ev.Sequence);
            }

            if (ev.Sequence > 0)
            {
                bool isSignal = string.Equals(ev.Event, "api.signal", StringComparison.Ordinal);
                (bool IsSignal, long Sequence) seqKey = (isSignal, ev.Sequence);
                batchEventsBySeq ??= new Dictionary<(bool IsSignal, long Sequence), OpenEvent>(Math.Min(events.Count, 1024));
                batchEventsBySeq[seqKey] = ev;
                StoreRecentRawEventBySequence(seqKey, ev);
            }
            else
            {
                batchZeroSeqEvents ??= [];
                batchZeroSeqEvents[(ev.Event, ev.ProcessId)] = ev;
            }

            if (ev.Event == "process.start" && ev.ProcessId > 0)
            {
                RecordProcessStartRingEntry(ev);
            }

            RecordEventIntoZone2ActivityBuckets(ev);
        }
    }

    private void StoreRecentRawEventBySequence((bool IsSignal, long Sequence) key, OpenEvent ev)
    {
        if (!_recentRawEventsBySeq.ContainsKey(key))
        {
            while (_redactedEventSeqOrder.Count >= MaxRedactedEventRingEntries)
            {
                (bool IsSignal, long Sequence) evicted = _redactedEventSeqOrder.Dequeue();
                _ = _recentRawEventsBySeq.Remove(evicted);
                _ = _redactedEventSummariesBySeq.Remove(evicted);
            }

            _redactedEventSeqOrder.Enqueue(key);
        }
        else
        {
            _ = _redactedEventSummariesBySeq.Remove(key);
        }

        _recentRawEventsBySeq[key] = ev;
    }

    private string? ResolveLazyRedactedSnippet(
        bool isSignal,
        long sequence,
        Dictionary<(bool IsSignal, long Sequence), OpenEvent>? batchEventsBySeq)
    {
        (bool IsSignal, long Sequence) key = (isSignal, sequence);
        if (_redactedEventSummariesBySeq.TryGetValue(key, out string? cached))
        {
            return cached;
        }

        OpenEvent? rawEvent = null;
        if (batchEventsBySeq is not null && batchEventsBySeq.TryGetValue(key, out OpenEvent? batchEv))
        {
            rawEvent = batchEv;
        }
        else if (_recentRawEventsBySeq.TryGetValue(key, out OpenEvent? ringEv))
        {
            rawEvent = ringEv;
        }

        if (rawEvent is null)
        {
            return null;
        }

        string formatted = FormatRedactedEventSnippet(rawEvent);
        if (formatted.Length > 0 && _recentRawEventsBySeq.ContainsKey(key))
        {
            _redactedEventSummariesBySeq[key] = formatted;
        }

        return formatted.Length > 0 ? formatted : null;
    }

    private void RecordProcessStartRingEntry(OpenEvent ev)
    {
        ev.Fields.TryGetValue("process", out string? rawProc);
        ev.Fields.TryGetValue("imagePath", out string? rawPath);
        ev.Fields.TryGetValue("commandLine", out string? rawCmd);

        ProcessTreeResolution tree = _adapter.ResolveTreeGroup(ev.ProcessId, ev.ProcessStartKey, ev.TrustLevel);
        string procName = TelemetryContextRedactor.RedactAndSanitizeForZone2(
            !string.IsNullOrWhiteSpace(rawProc) ? rawProc : tree.LeadActor,
            maxChars: 48,
            _mappedHostPathPrefixes,
            useHeadTailTruncation: false,
            _contextRedactor);
        if (procName.Length == 0)
        {
            procName = string.Create(CultureInfo.InvariantCulture, $"pid-{ev.ProcessId}");
        }

        string dirBucket = ClassifyDirectoryBucket(rawPath);
        string? redactedCmd = !string.IsNullOrWhiteSpace(rawCmd)
            ? TelemetryContextRedactor.RedactAndSanitizeForZone2(
                rawCmd,
                maxChars: 160,
                _mappedHostPathPrefixes,
                useHeadTailTruncation: true,
                _contextRedactor)
            : null;
        if (redactedCmd is { Length: 0 })
        {
            redactedCmd = null;
        }

        ProcessTrustSnapshot? trust = _processTrustTable.TryGetProcessTrust(ev.ProcessId, ev.ProcessStartKey);
        bool isBrowser = IsBrowserActorProcess(procName, trust);
        bool isUntrustedOrLolBin = TrustDampingPolicy.IsLolBin(procName)
            || (trust is not null && (trust.IsLolBin || trust.IsMixedTrustLineage || !trust.SignatureValid));

        (int Pid, ulong StartKey) key = (ev.ProcessId, ev.ProcessStartKey);
        if (_processStartRingByKey.TryGetValue(key, out RedactedProcessStartEntry existingEntry))
        {
            redactedCmd ??= existingEntry.RedactedCommandLine;
        }
        else
        {
            while (_processStartRingOrder.Count >= MaxProcessStartRingEntries)
            {
                (int Pid, ulong StartKey) oldest = _processStartRingOrder.Dequeue();
                _ = _processStartRingByKey.Remove(oldest);
                if (oldest.StartKey != 0UL)
                {
                    _ = _processStartRingByStartKey.Remove(oldest.StartKey);
                }
            }

            _processStartRingOrder.Enqueue(key);
        }

        var entry = new RedactedProcessStartEntry(
            ProcessId: ev.ProcessId,
            ProcessStartKey: ev.ProcessStartKey,
            ParentProcessId: ev.ParentProcessId,
            ClusterId: tree.ExecutionTreeGroup,
            ProcessName: procName,
            DirBucket: dirBucket,
            RedactedCommandLine: redactedCmd,
            IsBrowser: isBrowser,
            IsUntrustedOrLolBin: isUntrustedOrLolBin);
        _processStartRingByKey[key] = entry;
        if (ev.ProcessStartKey != 0UL)
        {
            _processStartRingByStartKey[ev.ProcessStartKey] = key;
        }
    }

    private string FormatRedactedEventSnippet(OpenEvent ev)
    {
        string Redact(string? raw, int maxChars = 110) =>
            TelemetryContextRedactor.RedactAndSanitizeForZone2(
                raw,
                maxChars,
                _mappedHostPathPrefixes,
                useHeadTailTruncation: true,
                _contextRedactor);

        IReadOnlyDictionary<string, string> f = ev.Fields;
        string rawSummary;
        switch (ev.Event)
        {
            case "process.start":
            {
                f.TryGetValue("process", out string? proc);
                f.TryGetValue("commandLine", out string? cmd);
                rawSummary = !string.IsNullOrWhiteSpace(cmd)
                    ? $"proc:{proc ?? "unknown"} cmd={cmd}"
                    : $"proc:{proc ?? "unknown"}";
                break;
            }

            case "file.create":
            case "file.write":
            case "file.delete":
            case "file.read":
            case "disk.file":
            {
                f.TryGetValue("path", out string? path);
                rawSummary = $"{ev.Event}:{path}";
                break;
            }

            case "file.rename":
            {
                f.TryGetValue("oldPath", out string? oldPath);
                f.TryGetValue("path", out string? newPath);
                rawSummary = !string.IsNullOrWhiteSpace(oldPath)
                    ? $"file.rename:{oldPath}->{newPath}"
                    : $"file.rename:{newPath}";
                break;
            }

            case "registry.set":
            case "registry.delete":
            case "registry.createKey":
            case "registry.deleteKey":
            case "disk.registry":
            {
                f.TryGetValue("key", out string? key);
                f.TryGetValue("value", out string? val);
                f.TryGetValue("data", out string? data);
                rawSummary = !string.IsNullOrWhiteSpace(val)
                    ? (!string.IsNullOrWhiteSpace(data) ? $"{ev.Event}:{key}\\{val}={data}" : $"{ev.Event}:{key}\\{val}")
                    : $"{ev.Event}:{key}";
                break;
            }

            case "network.observe":
            {
                f.TryGetValue("protocol", out string? proto);
                f.TryGetValue("domain", out string? domain);
                f.TryGetValue("endpoint", out string? ep);
                ushort port = f.TryGetValue("port", out string? portStr)
                    && ushort.TryParse(portStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out ushort p)
                    ? p
                    : (ushort)0;
                bool blocked = f.TryGetValue("blocked", out string? blk) && string.Equals(blk, "true", StringComparison.Ordinal);
                string sanitizedDest = TelemetryContextRedactor.SanitizeNetworkDestinationForZone2(
                    !string.IsNullOrWhiteSpace(domain) ? domain : ep,
                    port,
                    blocked,
                    _mappedHostPathPrefixes,
                    _contextRedactor);
                return blocked ? $"net:{proto ?? "TCP"} {sanitizedDest} [blocked]" : $"net:{proto ?? "TCP"} {sanitizedDest}";
            }

            case "dns.query":
            {
                f.TryGetValue("domain", out string? domain);
                f.TryGetValue("dnsQueryType", out string? qtype);
                string safeDomain = TelemetryContextRedactor.SanitizeUrlOrEndpointPrivateAndImdsHosts(domain);
                rawSummary = !string.IsNullOrWhiteSpace(qtype) ? $"dns:{safeDomain} qtype={qtype}" : $"dns:{safeDomain}";
                break;
            }

            case "api.call":
            case "api.signal":
            {
                f.TryGetValue("api", out string? api);
                string? rawRemoteUrl = f.GetValueOrDefault("remoteUrl");
                string? sanitizedUrl = !string.IsNullOrWhiteSpace(rawRemoteUrl)
                    ? TelemetryContextRedactor.SanitizeUrlOrEndpointPrivateAndImdsHosts(rawRemoteUrl)
                    : null;
                string? rawDomain = f.GetValueOrDefault("domain");
                string? sanitizedDomain = !string.IsNullOrWhiteSpace(rawDomain)
                    ? TelemetryContextRedactor.SanitizeUrlOrEndpointPrivateAndImdsHosts(rawDomain)
                    : null;
                string? argHint = f.GetValueOrDefault("path")
                    ?? sanitizedUrl
                    ?? sanitizedDomain
                    ?? f.GetValueOrDefault("pipeName")
                    ?? f.GetValueOrDefault("driverName")
                    ?? f.GetValueOrDefault("serviceName")
                    ?? f.GetValueOrDefault("module")
                    ?? f.GetValueOrDefault("clsid")
                    ?? f.GetValueOrDefault("privilegeName")
                    ?? f.GetValueOrDefault("hookType")
                    ?? f.GetValueOrDefault("tag");
                rawSummary = !string.IsNullOrWhiteSpace(argHint) ? $"api:{api} ({argHint})" : $"api:{api}";
                break;
            }

            case "script.observe":
            {
                f.TryGetValue("scriptKind", out string? kind);
                f.TryGetValue("contentTags", out string? tags);
                f.TryGetValue("path", out string? path);
                rawSummary = !string.IsNullOrWhiteSpace(tags)
                    ? $"script({kind ?? "script"}):tags={tags}"
                    : $"script({kind ?? "script"}):{path ?? "inline"}";
                break;
            }

            case "wmi.query":
            case "wmi.exec":
            case "wmi.subscription":
            {
                f.TryGetValue("wmiClass", out string? cls);
                f.TryGetValue("commandLine", out string? cmd);
                f.TryGetValue("wmiQuery", out string? q);
                rawSummary = $"{ev.Event}:{cls} {cmd ?? q}".Trim();
                break;
            }

            case "service.event":
            {
                f.TryGetValue("action", out string? act);
                f.TryGetValue("serviceName", out string? svc);
                f.TryGetValue("imagePath", out string? img);
                rawSummary = $"svc({act}):{svc} {img}".Trim();
                break;
            }

            case "task.event":
            {
                f.TryGetValue("action", out string? act);
                f.TryGetValue("taskName", out string? task);
                f.TryGetValue("commandLine", out string? cmd);
                rawSummary = $"task({act}):{task} {cmd}".Trim();
                break;
            }

            case "process.access":
            case "thread.context":
            {
                f.TryGetValue("action", out string? act);
                f.TryGetValue("targetProcess", out string? target);
                f.TryGetValue("accessMask", out string? mask);
                rawSummary = $"{ev.Event}({act}):{target} {mask}".Trim();
                break;
            }

            case "bits.event":
            {
                f.TryGetValue("action", out string? act);
                f.TryGetValue("remoteUrl", out string? url);
                f.TryGetValue("localPath", out string? local);
                string safeUrl = TelemetryContextRedactor.SanitizeUrlOrEndpointPrivateAndImdsHosts(url);
                rawSummary = $"bits({act}):{safeUrl}->{local}";
                break;
            }

            case "object.create":
            {
                f.TryGetValue("kind", out string? kind);
                f.TryGetValue("pipeName", out string? pipe);
                f.TryGetValue("name", out string? name);
                rawSummary = $"obj({kind}):{pipe ?? name}";
                break;
            }

            case "module.load":
            {
                f.TryGetValue("path", out string? path);
                rawSummary = $"mod:{path}";
                break;
            }

            case "host.signal":
            {
                f.TryGetValue("signal", out string? sig);
                f.TryGetValue("summary", out string? sum);
                rawSummary = !string.IsNullOrWhiteSpace(sum) ? $"host:{sig} {sum}" : $"host:{sig}";
                break;
            }

            default:
                return string.Empty;
        }

        return Redact(rawSummary, maxChars: 136);
    }

    private void RecordEventIntoZone2ActivityBuckets(OpenEvent ev)
    {
        IReadOnlyDictionary<string, string> f = ev.Fields;
        switch (ev.Event)
        {
            case "network.observe":
            {
                f.TryGetValue("domain", out string? domain);
                f.TryGetValue("endpoint", out string? ep);
                if (string.IsNullOrWhiteSpace(domain) && string.IsNullOrWhiteSpace(ep))
                {
                    break;
                }

                ushort port = f.TryGetValue("port", out string? portStr)
                    && ushort.TryParse(portStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out ushort p)
                    ? p
                    : (ushort)0;
                bool blocked = f.TryGetValue("blocked", out string? blk) && string.Equals(blk, "true", StringComparison.Ordinal);
                string formatted = TelemetryContextRedactor.SanitizeNetworkDestinationForZone2(
                    !string.IsNullOrWhiteSpace(domain) ? domain : ep,
                    port,
                    blocked,
                    _mappedHostPathPrefixes,
                    _contextRedactor);
                AddBoundedUniqueZone2Item(_zone2NetworkEndpoints, formatted, maxChars: 72);
                break;
            }

            case "dns.query":
            {
                if (f.TryGetValue("domain", out string? domain) && !string.IsNullOrWhiteSpace(domain))
                {
                    string safeDns = TelemetryContextRedactor.SanitizeUrlOrEndpointPrivateAndImdsHosts("dns:" + domain);
                    AddBoundedUniqueZone2Item(_zone2NetworkEndpoints, safeDns, maxChars: 72);
                }

                break;
            }

            case "file.read":
            {
                if (f.TryGetValue("path", out string? readPath)
                    && !string.IsNullOrWhiteSpace(readPath)
                    && IsSensitiveZone2ReadPath(readPath))
                {
                    AddBoundedUniqueZone2Item(_zone2NotableFiles, "read:" + readPath, maxChars: 136);
                }

                break;
            }

            case "file.create":
            case "file.write":
            case "file.rename":
            case "disk.file":
            {
                if (f.TryGetValue("path", out string? path) && !string.IsNullOrWhiteSpace(path))
                {
                    string ext = Path.GetExtension(path);
                    bool notable = (ext.Length > 0 && s_executableDropExtensions.Contains(ext))
                        || path.Contains(@"\Startup\", StringComparison.OrdinalIgnoreCase)
                        || path.Contains(@"\System32\Tasks\", StringComparison.OrdinalIgnoreCase)
                        || (f.TryGetValue("isPeHeader", out string? pe) && string.Equals(pe, "true", StringComparison.Ordinal));
                    if (notable)
                    {
                        AddBoundedUniqueZone2Item(_zone2NotableFiles, path, maxChars: 136);
                    }

                    if (path.Contains(@"\Startup\", StringComparison.OrdinalIgnoreCase)
                        || path.Contains(@"\System32\Tasks\", StringComparison.OrdinalIgnoreCase))
                    {
                        AddBoundedUniqueZone2Item(_zone2PersistenceWrites, "file:" + path, maxChars: 136);
                    }
                }

                break;
            }

            case "registry.set":
            case "disk.registry":
            {
                if (f.TryGetValue("isPersistence", out string? persist)
                    && string.Equals(persist, "true", StringComparison.Ordinal)
                    && f.TryGetValue("key", out string? key))
                {
                    f.TryGetValue("value", out string? val);
                    AddBoundedUniqueZone2Item(
                        _zone2PersistenceWrites,
                        !string.IsNullOrWhiteSpace(val) ? $"reg:{key}\\{val}" : $"reg:{key}",
                        maxChars: 136);
                }

                break;
            }

            case "service.event":
            {
                if (f.TryGetValue("serviceName", out string? svc) && !string.IsNullOrWhiteSpace(svc))
                {
                    f.TryGetValue("imagePath", out string? img);
                    AddBoundedUniqueZone2Item(
                        _zone2PersistenceWrites,
                        !string.IsNullOrWhiteSpace(img) ? $"svc:{svc}={img}" : $"svc:{svc}",
                        maxChars: 136);
                }

                break;
            }

            case "task.event":
            {
                if (f.TryGetValue("taskName", out string? task) && !string.IsNullOrWhiteSpace(task))
                {
                    f.TryGetValue("commandLine", out string? cmd);
                    AddBoundedUniqueZone2Item(
                        _zone2PersistenceWrites,
                        !string.IsNullOrWhiteSpace(cmd) ? $"task:{task}={cmd}" : $"task:{task}",
                        maxChars: 136);
                }

                break;
            }

            case "wmi.subscription":
            {
                if (f.TryGetValue("wmiClass", out string? cls) && !string.IsNullOrWhiteSpace(cls))
                {
                    AddBoundedUniqueZone2Item(_zone2PersistenceWrites, "wmi:" + cls, maxChars: 136);
                }

                break;
            }

            case "bits.event":
            {
                f.TryGetValue("remoteUrl", out string? url);
                f.TryGetValue("localPath", out string? local);
                if (!string.IsNullOrWhiteSpace(url))
                {
                    string safeBits = TelemetryContextRedactor.SanitizeUrlOrEndpointPrivateAndImdsHosts("bits:" + url);
                    AddBoundedUniqueZone2Item(_zone2NetworkEndpoints, safeBits, maxChars: 72);
                }

                if (!string.IsNullOrWhiteSpace(local))
                {
                    AddBoundedUniqueZone2Item(_zone2NotableFiles, "bits:" + local, maxChars: 136);
                }

                break;
            }

            case "script.observe":
            {
                if (f.TryGetValue("contentTags", out string? tags) && !string.IsNullOrWhiteSpace(tags))
                {
                    AddBoundedUniqueZone2Item(_zone2ScriptTokens, "tags:" + tags, maxChars: 120);
                }

                break;
            }

            case "api.call":
            {
                if (f.TryGetValue("api", out string? apiName) && !string.IsNullOrWhiteSpace(apiName))
                {
                    string? trustTok = f.GetValueOrDefault("trust");
                    bool isUnbacked = string.Equals(trustTok, "other", StringComparison.Ordinal);
                    bool isSystem = string.Equals(trustTok, "system", StringComparison.Ordinal);
                    bool isRemote = f.TryGetValue("isRemote", out string? remTok)
                        && string.Equals(remTok, "true", StringComparison.Ordinal);
                    bool hasSuspiciousTag = f.TryGetValue("tag", out string? tagTok)
                        && !string.IsNullOrWhiteSpace(tagTok);
                    if (isUnbacked || hasSuspiciousTag || (isRemote && !isSystem))
                    {
                        string snippet = FormatRedactedEventSnippet(ev);
                        if (snippet.Length > 0)
                        {
                            string entry = isUnbacked
                                ? $"[unbacked] {snippet}"
                                : (hasSuspiciousTag ? $"[{tagTok}] {snippet}" : snippet);
                            AddBoundedUniqueZone2Item(_zone2SuspiciousApiCalls, entry, maxChars: 136);
                        }
                    }
                }

                break;
            }

            case "api.signal":
            {
                // Looking at the monitoring agent without any right to change it is recorded, but is not suspicious.
                if (f.TryGetValue("api", out string? sigCode)
                    && !string.IsNullOrWhiteSpace(sigCode)
                    && sigCode is not ("AgentRegistryObserved" or "AgentProcessAccessObserved"))
                {
                    string cat = f.GetValueOrDefault("category") ?? string.Empty;
                    string entry = cat.Length > 0
                        ? $"sig:{sigCode} ({cat})"
                        : $"sig:{sigCode}";
                    AddBoundedUniqueZone2Item(_zone2SuspiciousApiCalls, entry, maxChars: 120);
                }

                break;
            }
        }
    }

    private static bool IsSensitiveZone2ReadPath(string path) =>
        path.Contains(@"\.ssh\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\.aws\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\.kube\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Login Data", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Local State", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Cookies", StringComparison.OrdinalIgnoreCase)
        || path.Contains("password", StringComparison.OrdinalIgnoreCase)
        || path.Contains("wallet", StringComparison.OrdinalIgnoreCase)
        || path.Contains("seed_phrase", StringComparison.OrdinalIgnoreCase)
        || path.Contains("recovery", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".pem", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".ppk", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".ovpn", StringComparison.OrdinalIgnoreCase);

    private void AddBoundedUniqueZone2Item(List<string> bucket, string rawValue, int maxChars)
    {
        string clean = TelemetryContextRedactor.RedactAndSanitizeForZone2(
            rawValue,
            maxChars,
            _mappedHostPathPrefixes,
            useHeadTailTruncation: true,
            _contextRedactor);
        if (clean.Length == 0)
        {
            return;
        }

        for (int i = 0; i < bucket.Count; i++)
        {
            if (string.Equals(bucket[i], clean, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        if (bucket.Count >= MaxZone2ActivityItemsPerBucket)
        {
            bucket.RemoveAt(0);
        }

        bucket.Add(clean);
    }

    private bool IsMatchUnbackedApiCaller(OpenMatch match, HashSet<long>? unbackedApiSequences)
    {
        if (unbackedApiSequences is null || unbackedApiSequences.Count == 0)
        {
            return false;
        }

        // api.signal uses an independent 1-based sequence counter; never match it against api.call sequences.
        bool isSignalMatch = string.Equals(match.Hit.Event, "api.signal", StringComparison.Ordinal);
        if (!isSignalMatch && match.Hit.Sequence > 0 && unbackedApiSequences.Contains(match.Hit.Sequence))
        {
            return true;
        }

        if (match.Hit.ActivitySequences is { Length: > 0 } seqs)
        {
            for (int i = 0; i < seqs.Length; i++)
            {
                if (unbackedApiSequences.Contains(seqs[i]))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private List<string>? ResolveEvidenceSnippetsForMatch(
        OpenMatch match,
        ulong resolvedStartKey,
        Dictionary<(bool IsSignal, long Sequence), OpenEvent>? batchEventsBySeq,
        Dictionary<(string EventName, int Pid), OpenEvent>? batchZeroSeqEvents)
    {
        List<string>? snippets = null;

        void AddSnippet(string? candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate))
            {
                return;
            }

            snippets ??= new List<string>(3);
            if (snippets.Count >= 3 || snippets.Contains(candidate, StringComparer.OrdinalIgnoreCase))
            {
                return;
            }

            snippets.Add(candidate);
        }

        // 1. Cross-batch / multi-step sequence and activityGraph evidence via ActivitySequences (O(1) lazy redaction).
        if (match.Hit.ActivitySequences is { Length: > 0 } activitySeqs)
        {
            for (int i = 0; i < activitySeqs.Length; i++)
            {
                long seq = activitySeqs[i];
                if (seq > 0)
                {
                    AddSnippet(
                        ResolveLazyRedactedSnippet(isSignal: false, seq, batchEventsBySeq)
                        ?? ResolveLazyRedactedSnippet(isSignal: true, seq, batchEventsBySeq));
                }
            }
        }

        // 2. Process-graph evidence via GraphProcessStartKeys (O(1) lookup in 256-entry process.start ring).
        if (match.Hit.GraphProcessStartKeys is { Count: > 0 } graphKeys)
        {
            for (int i = 0; i < graphKeys.Count; i++)
            {
                ulong key = graphKeys[i];
                if (key != 0UL
                    && _processStartRingByStartKey.TryGetValue(key, out (int Pid, ulong StartKey) procKey)
                    && _processStartRingByKey.TryGetValue(procKey, out RedactedProcessStartEntry procEntry))
                {
                    string procSnippet = !string.IsNullOrWhiteSpace(procEntry.RedactedCommandLine)
                        ? $"proc:{procEntry.ProcessName} cmd={procEntry.RedactedCommandLine}"
                        : $"proc:{procEntry.ProcessName} ({procEntry.DirBucket})";
                    AddSnippet(procSnippet);
                }
            }
        }

        // 3. Single-event sequenced match lookup (O(1) lazy redaction, isolated by api.signal vs operation namespace).
        bool isSignalDirect = string.Equals(match.Hit.Event, "api.signal", StringComparison.Ordinal);
        if (match.Hit.Sequence > 0)
        {
            AddSnippet(ResolveLazyRedactedSnippet(isSignalDirect, match.Hit.Sequence, batchEventsBySeq));
        }

        // 4. Fallback for Sequence == 0 events (process.start, host.signal, disk.file, disk.registry, host network).
        if ((snippets is null || snippets.Count == 0)
            && batchZeroSeqEvents is not null
            && batchZeroSeqEvents.TryGetValue((match.Hit.Event, match.ProcessId), out OpenEvent? zeroSeqEvent))
        {
            AddSnippet(FormatRedactedEventSnippet(zeroSeqEvent));
        }

        if ((snippets is null || snippets.Count == 0)
            && match.ProcessId > 0
            && resolvedStartKey != 0UL
            && _processStartRingByKey.TryGetValue((match.ProcessId, resolvedStartKey), out RedactedProcessStartEntry fallbackProc))
        {
            string procSnippet = !string.IsNullOrWhiteSpace(fallbackProc.RedactedCommandLine)
                ? $"proc:{fallbackProc.ProcessName} cmd={fallbackProc.RedactedCommandLine}"
                : $"proc:{fallbackProc.ProcessName} ({fallbackProc.DirBucket})";
            AddSnippet(procSnippet);
        }

        return snippets;
    }

    private static IReadOnlyList<string>? MergeEvidenceSummaries(
        IReadOnlyList<string>? existing,
        IReadOnlyList<string>? incoming)
    {
        if (incoming is null or { Count: 0 })
        {
            return existing;
        }

        var merged = existing is { Count: > 0 }
            ? new List<string>(Math.Min(MaxEvidenceSnippetsPerFinding, existing.Count + incoming.Count))
            : new List<string>(Math.Min(MaxEvidenceSnippetsPerFinding, incoming.Count));

        if (existing is { Count: > 0 })
        {
            for (int i = 0; i < existing.Count && merged.Count < MaxEvidenceSnippetsPerFinding; i++)
            {
                if (!string.IsNullOrWhiteSpace(existing[i]))
                {
                    merged.Add(existing[i]);
                }
            }
        }

        for (int i = 0; i < incoming.Count && merged.Count < MaxEvidenceSnippetsPerFinding; i++)
        {
            string candidate = incoming[i];
            if (!string.IsNullOrWhiteSpace(candidate)
                && !merged.Contains(candidate, StringComparer.OrdinalIgnoreCase))
            {
                merged.Add(candidate);
            }
        }

        return merged.Count > 0 ? merged : existing;
    }

    private JuliusUntrustedContextDigest? BuildZone2UntrustedContextDigest(string? worstClusterId)
    {
        var procEntries = new List<JuliusUntrustedProcessEntry>(Math.Min(16, _processStartRingByKey.Count));
        if (_processStartRingByKey.Count > 0)
        {
            var orderedProcs = new List<RedactedProcessStartEntry>(_processStartRingByKey.Values);
            orderedProcs.Sort((a, b) =>
            {
                bool aWorst = !string.IsNullOrEmpty(worstClusterId)
                    && string.Equals(a.ClusterId, worstClusterId, StringComparison.Ordinal);
                bool bWorst = !string.IsNullOrEmpty(worstClusterId)
                    && string.Equals(b.ClusterId, worstClusterId, StringComparison.Ordinal);
                if (aWorst != bWorst)
                {
                    return bWorst.CompareTo(aWorst);
                }

                if (a.IsUntrustedOrLolBin != b.IsUntrustedOrLolBin)
                {
                    return b.IsUntrustedOrLolBin.CompareTo(a.IsUntrustedOrLolBin);
                }

                if (a.IsBrowser != b.IsBrowser)
                {
                    return a.IsBrowser.CompareTo(b.IsBrowser);
                }

                bool aHasCmd = !string.IsNullOrWhiteSpace(a.RedactedCommandLine);
                bool bHasCmd = !string.IsNullOrWhiteSpace(b.RedactedCommandLine);
                if (aHasCmd != bHasCmd)
                {
                    return bHasCmd.CompareTo(aHasCmd);
                }

                return b.ProcessId.CompareTo(a.ProcessId);
            });

            for (int i = 0; i < orderedProcs.Count && procEntries.Count < 16; i++)
            {
                RedactedProcessStartEntry p = orderedProcs[i];
                procEntries.Add(new JuliusUntrustedProcessEntry(
                    ProcessId: p.ProcessId,
                    ParentProcessId: p.ParentProcessId,
                    ClusterId: p.ClusterId,
                    ProcessName: p.ProcessName,
                    DirBucket: p.DirBucket,
                    CommandLineSnippet: p.RedactedCommandLine));
            }
        }

        var ruleEvidence = new List<JuliusUntrustedRuleEvidenceEntry>(16);
        if (_sessionFindings.Count > 0)
        {
            var orderedFindings = new List<DetectionFindingDto>(_sessionFindings.Values);
            orderedFindings.Sort(static (a, b) =>
            {
                int cmp = b.Severity.CompareTo(a.Severity);
                if (cmp != 0)
                {
                    return cmp;
                }

                cmp = b.IsStrong.CompareTo(a.IsStrong);
                return cmp != 0 ? cmp : b.Occurrences.CompareTo(a.Occurrences);
            });

            for (int i = 0; i < orderedFindings.Count && ruleEvidence.Count < 16; i++)
            {
                DetectionFindingDto f = orderedFindings[i];
                if (f.EvidenceSummaries is { Count: > 0 } evList)
                {
                    string safeRuleId = f.Layer == CoreAstaRuleLayer.Custom ? "custom.rule" : f.RuleId;
                    ruleEvidence.Add(new JuliusUntrustedRuleEvidenceEntry(
                        RuleId: safeRuleId,
                        ClusterId: f.ExecutionTreeGroup,
                        EvidenceSnippets: evList));
                }
            }
        }

        if (procEntries.Count == 0
            && ruleEvidence.Count == 0
            && _zone2NetworkEndpoints.Count == 0
            && _zone2NotableFiles.Count == 0
            && _zone2PersistenceWrites.Count == 0
            && _zone2ScriptTokens.Count == 0
            && _zone2SuspiciousApiCalls.Count == 0)
        {
            return null;
        }

        return new JuliusUntrustedContextDigest(
            Processes: procEntries,
            RuleEvidence: ruleEvidence,
            NetworkEndpoints: _zone2NetworkEndpoints.Count > 0 ? [.. _zone2NetworkEndpoints] : null,
            NotableFiles: _zone2NotableFiles.Count > 0 ? [.. _zone2NotableFiles] : null,
            PersistenceWrites: _zone2PersistenceWrites.Count > 0 ? [.. _zone2PersistenceWrites] : null,
            ScriptTokens: _zone2ScriptTokens.Count > 0 ? [.. _zone2ScriptTokens] : null,
            SuspiciousApiCalls: _zone2SuspiciousApiCalls.Count > 0 ? [.. _zone2SuspiciousApiCalls] : null);
    }

    private static bool IsBrowserOrTempCachePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        return path.Contains(@"\Cache\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Code Cache\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\GPUCache\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\cache2\", StringComparison.OrdinalIgnoreCase)
            || path.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase);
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
        string? primaryTactic = entry?.PrimaryTactic
            ?? (attckIds is { Count: > 0 } ? RuleCatalogMetadata.ResolveAttackTactic(attckIds[0]) : null);
        string? ruleRole = entry is not null
            ? entry.Role switch
            {
                RuleRole.Profile => "BenignProfile",
                RuleRole.Descriptor => JuliusScoringEngine.DescriptorRuleRole,
                _ => "Observation",
            }
            : null;
        int? hardCeilingCap = coreLayer != CoreAstaRuleLayer.Custom
            && entry is not null
            && entry.HardCeilingCap < RuleCatalogMetadata.NoHardCeiling
            ? entry.HardCeilingCap
            : null;
        bool isRedline = coreLayer != CoreAstaRuleLayer.Custom && (entry?.IsRedline ?? false);
        string resolvedPackId = SandboxTelemetryDatabase.ResolveCanonicalPackIdForDto(ruleId, coreLayer, entry?.PackId);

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
            MaliciousContributions: maliciousContributions,
            PrimaryTactic: primaryTactic,
            RuleRole: ruleRole,
            IsRedline: isRedline,
            HardCeilingCap: hardCeilingCap,
            PackId: resolvedPackId);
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
            fallbackCeiling30: false) with
        {
            // The stored finding knows whether any rule of its group was strong; the catalog only knows the last one.
            IsStrong = dto.IsStrong || entry is { IsStrong: true },
            IsRedline = IsRedlineRule(dto.Layer, dto.RuleId),
        };
    }

    private static TelemetrySignalSeverity MapMatchSeverity(OpenMatch match, TelemetryTrustLevel trustLevel)
    {
        return match.Severity switch
        {
            "malicious" => trustLevel == TelemetryTrustLevel.HostVerified
                || match.CatalogEntry.HardCeilingCap <= JuliusScoringEngine.HardCeilingPhase34Corroborated
                    ? TelemetrySignalSeverity.Critical
                    : TelemetrySignalSeverity.High,
            "suspicious" => !match.CatalogEntry.IsLowConfidenceNoise
                && (match.Layer == MatcherAstaRuleLayer.Specific
                    || match.CatalogEntry.HardCeilingCap < RuleCatalogMetadata.NoHardCeiling
                    || (match.Layer == MatcherAstaRuleLayer.ApiHook && match.CatalogEntry.IsStrong))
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
