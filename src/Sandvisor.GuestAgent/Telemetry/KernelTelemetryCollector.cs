using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Native AOT real-time Windows kernel ETW telemetry collector capturing process chains,
/// filesystem mutations, registry edits (with persistence detection), TCP/UDP outbound
/// network connections, and DNS IP-to-domain resolutions into bounded ring buffers.
/// </summary>
public sealed partial class KernelTelemetryCollector : IDisposable
{
    private sealed record UntrackedProcessSnapshot(
        int ParentProcessId,
        string ImageName,
        string? ImagePath,
        string? CommandLine,
        DateTimeOffset StartedAtUtc,
        DateTimeOffset? ExitedAtUtc = null,
        int? ExitCode = null,
        ulong ProcessStartKey = 0,
        ulong ParentProcessStartKey = 0,
        int CreatorProcessId = 0,
        string? CreationMethod = null);

    private sealed record PendingFileActivation(
        string WatchedFilePath,
        string? HandlerExecutablePath,
        string? HandlerExecutableName,
        string? PackageFullName,
        string? PackageFamilyName,
        long CreatedTimestamp);

    private sealed record PendingPackageActivation(
        string? PackageFullName,
        string? PackageFamilyName,
        long CreatedTimestamp);

    private readonly record struct ExitedTrackedParent(
        int ProcessId,
        ulong ProcessStartKey,
        long ExitedTimestamp);

    private readonly record struct EndedProcess(
        ulong ProcessStartKey,
        string? Name,
        DateTimeOffset EndedAtUtc,
        long EndedTimestamp);

    private readonly record struct ServiceClientAttribution(
        int ClientProcessId,
        ulong ClientProcessStartKey,
        long Timestamp,
        ServiceStartRequest FirstRequest);

    // What was known when a tracked process first touched a service. A service host that is older than this
    // cannot have been created for the request.
    private readonly record struct ServiceStartRequest(
        DateTimeOffset? RequestedAtUtc,
        ulong RequesterStartKey,
        ulong NewestProcessStartKey);

    private readonly record struct ScheduledTaskAttribution(
        int CreatorProcessId,
        long Timestamp);

    private readonly record struct BreakawayHint(
        int CreatorProcessId,
        string CreationMethod,
        string? CommandLine,
        long Timestamp);

    private readonly record struct EarlyBootServiceStart(
        int ProcessId,
        string ServiceName,
        string? ImageName,
        long Timestamp,
        DateTimeOffset ObservedAtUtc,
        ulong ProcessStartKey);

    private readonly record struct EarlyBootScheduledTaskStart(
        int ProcessId,
        string NormalizedTaskName,
        string? ActionPath,
        long Timestamp,
        DateTimeOffset ObservedAtUtc,
        ulong ProcessStartKey);

    internal event Action<int, ulong>? TrackedProcessPromoted;

    internal readonly record struct DropCounterWatermark(
        long FileReadDropped,
        long FileMutationDropped,
        long RegistryDropped,
        long NetworkDropped,
        long ApiDropped,
        long SignalDropped,
        long ApiShed);

    private readonly record struct FileActionThrottleKey(
        int Pid,
        ulong StartKey,
        string Action,
        string Path,
        bool HasTransferSize);

    private sealed class FileActionThrottleKeyComparer : IEqualityComparer<FileActionThrottleKey>
    {
        public bool Equals(FileActionThrottleKey x, FileActionThrottleKey y) =>
            x.Pid == y.Pid
            && x.StartKey == y.StartKey
            && x.HasTransferSize == y.HasTransferSize
            && string.Equals(x.Action, y.Action, StringComparison.Ordinal)
            && string.Equals(x.Path, y.Path, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode(FileActionThrottleKey obj) =>
            HashCode.Combine(
                obj.Pid,
                obj.StartKey,
                obj.HasTransferSize,
                StringComparer.Ordinal.GetHashCode(obj.Action),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Path));
    }

    private sealed class TwoGenerationCache<TKey, TValue>
        where TKey : notnull
    {
        private readonly int _maxPerGeneration;
        private Dictionary<TKey, TValue> _current;
        private Dictionary<TKey, TValue> _previous;

        public TwoGenerationCache(int maxPerGeneration, IEqualityComparer<TKey>? comparer = null)
        {
            _maxPerGeneration = maxPerGeneration;
            _current = new Dictionary<TKey, TValue>(comparer);
            _previous = new Dictionary<TKey, TValue>(comparer);
        }

        public bool TryGetValue(TKey key, out TValue value)
        {
            if (_current.TryGetValue(key, out value!))
            {
                return true;
            }

            if (_previous.TryGetValue(key, out value!))
            {
                if (_current.Count < _maxPerGeneration)
                {
                    _current[key] = value;
                }

                return true;
            }

            return false;
        }

        public void Set(TKey key, TValue value)
        {
            if (_current.Count >= _maxPerGeneration && !_current.ContainsKey(key))
            {
                _previous.Clear();
                (_current, _previous) = (_previous, _current);
            }

            _current[key] = value;
        }

        public void Remove(TKey key)
        {
            _ = _current.Remove(key);
            _ = _previous.Remove(key);
        }

        public void Clear()
        {
            _current.Clear();
            _previous.Clear();
        }
    }

    public const string TraceSessionName = "SysDiagTrace";
    public const int MaxEventsPerCategory = 20_000;
    public const int MaxStructuredEtwEvents = 16_000;
    public const int MaxScriptBlobs = 512;
    public const int MaxQueuedFileReads = 2_000;
    public const int MaxDrainEventsPerCategory = 4_000;
    public const int MaxDrainIconsPerBatch = 128;
    internal const string FileReadAction = "Read";

    private const int Tier2HighWaterPercent = 95;

    private const ulong SyntheticInstanceKeyBase = 1UL << 63;
    private const int MaxTrackedProcesses = 2000;
    private const int MaxIconCacheEntries = 512;
    private const int MaxAttemptedIconPaths = 2048;
    private const int MaxIconExtractionsPerDrain = 16;
    private const int MaxKnownParents = 8192;
    private const int MaxStoppedPids = 16384;
    private const int MaxExplorerPids = 64;
    private const int MaxWatchedPaths = 512;
    private const int MaxPendingFileActivations = 64;
    private const int MaxObjectPathCacheEntries = 8192;
    private const int MaxDnsCacheEntries = 4096;
    private const int MaxWriteCoalesceEntries = 8192;
    private const int MaxBreakawayTrackingEntries = 256;
    private const int MaxSeededPersistenceTargets = 256;
    private const int MaxEarlyBootBreakawayRecords = 256;
    private const int MaxPreviewChars = 512;
    private const int MaxRegistryValueChars = 4096;

    // A program chooses these texts, and a frame that gets too long cannot be sent at all. At up to three bytes for
    // each character, a page of registry events and a page of file events fit into one frame together.
    private const int MaxPageTextChars = 1_000_000;
    private const long MaxValidFileTimeTicks = 2_650_467_743_999_999_999L;

    private static readonly TimeSpan s_exitedParentGracePeriod = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_excludedInfraPidGracePeriod = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_etwPruneRateLimit = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan s_remoteThreadChildSuppressionWindow = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan s_breakawayAttributionWindow = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan s_serviceRequestClockTolerance = TimeSpan.FromSeconds(1);

    private readonly string _sessionName;
    private readonly string _sysProcSessionName;
    private readonly string _bulkSessionName;
    private readonly string _watchdogSessionName;
    private readonly bool _enableEtwSession;
    private readonly int _currentProcessId;
    private readonly ILogger<KernelTelemetryCollector>? _logger;
    private readonly Lock _stateLock = new();
    private readonly Lock _etwLifecycleLock = new();
    private readonly SemaphoreSlim _activeZeroWakeup = new(0, 1);

    private readonly DevicePathNormalizer _pathNormalizer = new();
    private readonly Dictionary<ulong, TelemetryProcessRecord> _processesByInstanceKey = [];
    private readonly Dictionary<int, ulong> _activeInstanceKeyByPid = [];
    private readonly Dictionary<int, ulong> _activeStartKeyByPid = [];
    private readonly HashSet<int> _trackedPids = [];
    private readonly HashSet<int> _aliveTrackedPids = [];
    private readonly HashSet<int> _headlessExecTrackedPids = [];
    private readonly HashSet<int> _recentlyExitedHeadlessExecPids = [];
    private readonly Dictionary<int, ExitedTrackedParent> _recentlyExitedTrackedPids = [];
    private readonly Dictionary<ulong, long> _recentlyExitedStartKeys = [];

    // Tracked processes that ended a moment ago, by process ID. Read without a lock for every file event.
    private readonly ConcurrentDictionary<int, EndedProcess> _endedProcesses = new();
    private readonly HashSet<int> _stoppedPids = [];
    private readonly Queue<int> _stoppedPidOrder = new();
    private readonly HashSet<int> _explorerPids = [];
    private readonly Dictionary<int, int> _allKnownParents = [];
    private readonly Dictionary<int, List<int>> _childrenByParent = [];
    private readonly Queue<int> _knownParentInsertionOrder = new();
    private readonly Dictionary<int, UntrackedProcessSnapshot> _knownUntrackedMetadata = [];
    private readonly Dictionary<int, long> _processStartTimestamps = [];
    private ulong _newestProcessStartKey;
    private readonly Dictionary<string, int> _trackedPackageRefCounts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ServiceClientAttribution> _trackedServiceClients = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ScheduledTaskAttribution> _trackedScheduledTasks = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seededWatchedServiceNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seededWatchedScheduledTaskNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<EarlyBootServiceStart> _untrackedStartedServices = [];
    private readonly List<EarlyBootScheduledTaskStart> _untrackedStartedTasks = [];
    private readonly Dictionary<int, BreakawayHint> _pendingBreakawayHints = [];
    private readonly Dictionary<int, string> _packageByPid = [];
    private readonly HashSet<string> _watchedExecutablePaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _watchedDirectories = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<PendingFileActivation> _pendingFileActivations = [];
    private readonly List<PendingPackageActivation> _pendingPackageActivations = [];
    private readonly ConcurrentDictionary<int, byte> _trackedPidSet = new();
    private readonly ConcurrentDictionary<int, long> _excludedInfraPids = new();

    // Sandvisor's own processes: file name, and the paths it may run from. No path means any folder.
    private readonly ConcurrentDictionary<string, string[]> _excludedInfraProcessNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, string?> _processNameCache = new();
    private readonly ApiEventShedPolicy.KnownProcesses _apiShedProcesses;
    private readonly ProcessListingSampler _processListings = new();
    private readonly ConcurrentDictionary<string, string> _dnsCache = new(StringComparer.OrdinalIgnoreCase);
    private int _excludedInfraPidCount;

    // Single-threaded ETW consumer caches (reset only when ETW consumer thread is stopped).
    private readonly TwoGenerationCache<ulong, string> _fileObjects = new(MaxObjectPathCacheEntries);
    private readonly TwoGenerationCache<ulong, string> _fileKeys = new(MaxObjectPathCacheEntries);
    private readonly TwoGenerationCache<ulong, string> _registryKeyObjects = new(MaxObjectPathCacheEntries);
    private readonly TwoGenerationCache<FileActionThrottleKey, long> _recentFileWriteTicks =
        new(MaxWriteCoalesceEntries, new FileActionThrottleKeyComparer());

    private readonly RingDeque<TelemetryFileEvent> _fileEvents = new(MaxEventsPerCategory);
    private readonly RingDeque<TelemetryFileEvent> _fileReadEvents = new(MaxQueuedFileReads);
    private readonly RingDeque<TelemetryRegistryEvent> _registryEvents = new(MaxEventsPerCategory);
    private readonly RingDeque<TelemetryNetworkEvent> _networkEvents = new(MaxEventsPerCategory);
    private readonly RingDeque<TelemetryStructuredEtwEvent> _structuredEtwEvents = new(MaxStructuredEtwEvents);
    private readonly RingDeque<TelemetryScriptBlobEvent> _scriptBlobs = new(MaxScriptBlobs);
    private readonly HashSet<string> _attemptedIconPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _pendingIconPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _iconPngByPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _sentIconPaths = new(StringComparer.OrdinalIgnoreCase);

    private TelemetryProcessRecord[] _cachedSortedProcesses = [];
    private bool _processesDirty = true;
    private long _processRevision;
    private long _lastPruneTimestamp;
    private long _sequence;
    private ulong _sessionHandle;
    private ulong _sysProcSessionHandle;
    private ulong _bulkSessionHandle;
    private ulong _watchdogSessionHandle;
    private bool _started;
    private int _telemetryEnabled = 1;
    private int _trackInteractiveShellChildren;
    private int _hasCommandLineWatchTargets;
    private int _recentSchtasksCreatorPid;
    private long _recentSchtasksTimestamp;
    private int _etwActive;
    private int _sysProcActive;
    private int _stoppingEtw;
    private int _disposed;

    static KernelTelemetryCollector()
    {
        VerifyEtwNativeStructSizes();
    }

    public KernelTelemetryCollector(
        ILogger<KernelTelemetryCollector>? logger = null,
        string sessionName = TraceSessionName,
        bool enableEtwSession = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionName);

        _logger = logger;
        _sessionName = sessionName;
        _sysProcSessionName = string.Concat(sessionName, "_SysProc");
        _bulkSessionName = string.Concat(sessionName, "_Bulk");
        _watchdogSessionName = string.Concat(sessionName, "_Watchdog");
        _enableEtwSession = enableEtwSession;
        _currentProcessId = Environment.ProcessId;
        _apiShedProcesses = new ApiEventShedPolicy.KnownProcesses(_processNameCache, IsExcludedProcessId);
        string? processPath = Environment.ProcessPath;
        string? processDir = string.IsNullOrWhiteSpace(processPath)
            ? null
            : Path.GetDirectoryName(processPath);
        if (!string.IsNullOrWhiteSpace(processDir))
        {
            SetAgentDirectory(processDir);
        }

        // Windows may know the agent by another form of the same path than the one it was started with.
        AddExcludedInfraProcessName(processPath);
        AddExcludedInfraProcessName(TryQueryLiveProcessImagePath(_currentProcessId));
    }

    public bool IsEtwSessionActive => Volatile.Read(ref _etwActive) != 0;

    internal bool IsSysProcSessionActive => Volatile.Read(ref _sysProcActive) != 0;

    public bool IsTelemetryEnabled => Volatile.Read(ref _telemetryEnabled) != 0;

    public bool TrackInteractiveShellChildren => Volatile.Read(ref _trackInteractiveShellChildren) != 0;

    internal void PreTrackSuspendedChildPid(int processId)
    {
        if (processId <= 4
            || IsExcludedProcessId(processId)
            || Volatile.Read(ref _disposed) != 0
            || !IsTelemetryEnabled)
        {
            return;
        }

        _trackedPidBitmap.Set(processId);
    }

    internal IReadOnlyList<(int ProcessId, ulong ProcessStartKey)> GetAliveNonNoisyTrackedProcessesSnapshot()
    {
        if (Volatile.Read(ref _disposed) != 0 || !IsTelemetryEnabled)
        {
            return [];
        }

        lock (_stateLock)
        {
            if (_aliveTrackedPids.Count == 0)
            {
                return [];
            }

            List<(int ProcessId, ulong ProcessStartKey)> snapshot = new(_aliveTrackedPids.Count);
            foreach (int pid in _aliveTrackedPids)
            {
                if (pid <= 4 || IsExcludedProcessId(pid))
                {
                    continue;
                }

                if (_activeInstanceKeyByPid.TryGetValue(pid, out ulong instKey)
                    && _processesByInstanceKey.TryGetValue(instKey, out TelemetryProcessRecord? rec))
                {
                    if (!rec.IsAlive || IsNoisyOrInfraProcess(rec.ImageName, rec.ImagePath))
                    {
                        continue;
                    }

                    snapshot.Add((pid, rec.ProcessStartKey));
                }
            }

            return snapshot;
        }
    }

    private void NotifyTrackedProcessPromoted(int processId, ulong processStartKey)
    {
        if (processId <= 4 || IsExcludedProcessId(processId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        TrackedProcessPromoted?.Invoke(processId, processStartKey);
    }

    public int ActiveTrackedProcessCount
    {
        get
        {
            PruneExitedTrackedProcessesLockFree();
            lock (_stateLock)
            {
                return _aliveTrackedPids.Count;
            }
        }
    }

    public int ActiveNonExecTrackedProcessCount
    {
        get
        {
            PruneExitedTrackedProcessesLockFree();
            lock (_stateLock)
            {
                return CountNonExecAliveTrackedPidsLocked();
            }
        }
    }

    internal bool IsStarted
    {
        get
        {
            lock (_etwLifecycleLock)
            {
                return _started;
            }
        }
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        lock (_etwLifecycleLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || !IsTelemetryEnabled || _started)
            {
                return;
            }

            if (!_enableEtwSession)
            {
                _started = true;
                return;
            }

            DevicePathNormalizer.RefreshSystemDeviceMappings();
            SeedLiveProcessesFromSnapshot();
            _started = StartEtwSessionCore();
        }
    }

    public void SetTelemetryEnabled(bool enabled)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        lock (_etwLifecycleLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            bool wasEnabled = Volatile.Read(ref _telemetryEnabled) != 0;
            if (wasEnabled == enabled)
            {
                if (enabled && !_started && _enableEtwSession)
                {
                    DevicePathNormalizer.RefreshSystemDeviceMappings();
                    SeedLiveProcessesFromSnapshot();
                    _started = StartEtwSessionCore();
                }

                return;
            }

            Volatile.Write(ref _telemetryEnabled, enabled ? 1 : 0);

            if (!enabled)
            {
                StopEtwSessionCore();
                _started = false;
            }
            else if (_enableEtwSession)
            {
                DevicePathNormalizer.RefreshSystemDeviceMappings();
                SeedLiveProcessesFromSnapshot();
                _started = StartEtwSessionCore();
            }
            else
            {
                _started = true;
            }
        }
    }

    public GuestTelemetryBatch DrainOrGetSince(
        long afterSequence,
        string? agentInstanceId = null,
        long? afterProcessRevision = null)
    {
        ExtractPendingProcessIconsBestEffort();

        // Never hold _stateLock across OpenProcess/GetExitCodeProcess calls.
        // When the Correlator thread is active, it handles periodic pruning in the background.
        if (!IsCorrelatorActive)
        {
            PruneExitedTrackedProcessesLockFree();
        }

        lock (_stateLock)
        {
            if (afterSequence > 0)
            {
                TrimRingUpToSequence(_fileEvents, static e => e.Sequence, afterSequence);
                TrimRingUpToSequence(_fileReadEvents, static e => e.Sequence, afterSequence);
                TrimRingUpToSequence(_registryEvents, static e => e.Sequence, afterSequence);
                TrimRingUpToSequence(_networkEvents, static e => e.Sequence, afterSequence);
                TrimRingUpToSequence(_apiEvents, static e => e.Sequence, afterSequence);
                TrimRingUpToSequence(_structuredEtwEvents, static e => e.Sequence, afterSequence);
                TrimRingUpToSequence(_scriptBlobs, static e => e.Sequence, afterSequence);

                if (_lastPolledSignalSequence > 0)
                {
                    TrimRingUpToSequence(_securitySignals, static s => s.Sequence, _lastPolledSignalSequence);
                }

                _ackedDropWatermark = _sentDropWatermark;
            }
            else
            {
                _sentDropWatermark = _ackedDropWatermark;
                if (!afterProcessRevision.HasValue)
                {
                    _sentIconPaths.Clear();
                }
            }

            EnsureSortedProcessesLocked();

            bool omitUnchangedProcesses = afterProcessRevision.HasValue
                && afterProcessRevision.Value == _processRevision;
            IReadOnlyList<TelemetryProcessRecord> processesToSend = omitUnchangedProcesses
                ? []
                : _cachedSortedProcesses;

            long pageWatermark = _sequence;
            pageWatermark = ComputeRegistryPageWatermarkLocked(afterSequence, MaxDrainEventsPerCategory, pageWatermark);
            pageWatermark = ComputeCategoryPageWatermark(_networkEvents, static e => e.Sequence, afterSequence, MaxDrainEventsPerCategory, pageWatermark);
            pageWatermark = ComputeCategoryPageWatermark(_apiEvents, static e => e.Sequence, afterSequence, MaxDrainEventsPerCategory, pageWatermark);
            pageWatermark = ComputeCategoryPageWatermark(
                _structuredEtwEvents,
                static e => e.Sequence,
                afterSequence,
                Math.Min(MaxDrainEventsPerCategory, TelemetryStreamProtocol.MaxStructuredEtwEventsPerBatch),
                pageWatermark);
            pageWatermark = ComputeScriptBlobPageWatermarkLocked(afterSequence, pageWatermark);

            List<TelemetryFileEvent> files = ReadFilePageLocked(afterSequence, MaxDrainEventsPerCategory, ref pageWatermark);
            List<TelemetryRegistryEvent> registry = SliceRingRange(_registryEvents, static e => e.Sequence, afterSequence, pageWatermark);
            List<TelemetryNetworkEvent> network = SliceRingRange(_networkEvents, static e => e.Sequence, afterSequence, pageWatermark);
            List<TelemetryApiEvent>? apiEvents = SliceRingRangeOrNull(_apiEvents, static e => e.Sequence, afterSequence, pageWatermark);
            List<TelemetryStructuredEtwEvent>? structuredEtwEvents = SliceRingRangeOrNull(_structuredEtwEvents, static e => e.Sequence, afterSequence, pageWatermark);
            List<TelemetryScriptBlobEvent>? scriptBlobs = SliceRingRangeOrNull(_scriptBlobs, static e => e.Sequence, afterSequence, pageWatermark);

            long? batchProcessRevision = LimitProcessPageLocked(
                pageWatermark,
                files,
                registry,
                network,
                apiEvents,
                structuredEtwEvents,
                scriptBlobs,
                ref processesToSend);

            List<TelemetrySecuritySignal>? signals = null;
            if (_securitySignals.Count > 0)
            {
                long signalFloor = afterSequence > 0 ? _lastPolledSignalSequence : 0L;
                long highestSignalSeq = signalFloor;
                int signalStart = _securitySignals.UpperBoundBySequence(signalFloor, static s => s.Sequence);
                int availableSignals = _securitySignals.Count - signalStart;
                if (availableSignals > 0)
                {
                    int takeCount = Math.Min(availableSignals, MaxDrainEventsPerCategory);
                    signals = new List<TelemetrySecuritySignal>(takeCount);
                    for (int i = 0; i < takeCount; i++)
                    {
                        TelemetrySecuritySignal sig = _securitySignals[signalStart + i];
                        signals.Add(sig);
                        if (sig.Sequence > highestSignalSeq)
                        {
                            highestSignalSeq = sig.Sequence;
                        }
                    }
                }

                if (!batchProcessRevision.HasValue)
                {
                    HoldHookSuffix(ref signals, signalFloor, ref highestSignalSeq);
                }

                if (afterSequence > 0 && highestSignalSeq > _lastPolledSignalSequence)
                {
                    _lastPolledSignalSequence = highestSignalSeq;
                }
            }

            List<TelemetryHealthMetric>? healthMetrics = null;
            if (_healthMetrics.Count > 0)
            {
                healthMetrics = new List<TelemetryHealthMetric>(_healthMetrics.Count);
                if (afterSequence > 0)
                {
                    while (_healthMetrics.Count > 0)
                    {
                        healthMetrics.Add(_healthMetrics.Dequeue());
                    }
                }
                else
                {
                    foreach (TelemetryHealthMetric metric in _healthMetrics)
                    {
                        healthMetrics.Add(metric);
                    }
                }
            }

            List<TelemetryProcessCpuDelta>? cpuDeltas = DrainPendingProcessCpuDeltasLocked();
            TelemetryCategoryDropDelta? dropDelta = TakePendingDropDeltaLocked(out _);
            Dictionary<string, string>? iconsToSend = CollectUnsentIconsLocked();

            return new GuestTelemetryBatch(
                LastSequence: pageWatermark,
                Processes: processesToSend,
                Files: files,
                Registry: registry,
                Network: network,
                ProcessIconsBase64: iconsToSend,
                AgentInstanceId: string.IsNullOrWhiteSpace(agentInstanceId) ? null : agentInstanceId.Trim(),
                ProcessRevision: batchProcessRevision,
                ApiEvents: apiEvents,
                SecuritySignals: signals,
                HealthMetrics: healthMetrics,
                CategoryDropDelta: dropDelta,
                ProcessCpuDeltas: cpuDeltas,
                StructuredEtwEvents: structuredEtwEvents,
                ScriptBlobs: scriptBlobs);
        }
    }

    private long ComputeScriptBlobPageWatermarkLocked(long afterSequence, long currentWatermark)
    {
        if (_scriptBlobs.Count == 0)
        {
            return currentWatermark;
        }

        int startIdx = _scriptBlobs.UpperBoundBySequence(afterSequence, static b => b.Sequence);
        if (startIdx >= _scriptBlobs.Count)
        {
            return currentWatermark;
        }

        int count = 0;
        int totalUtf8Bytes = 0;
        long lastIncludedSeq = afterSequence;
        for (int i = startIdx; i < _scriptBlobs.Count; i++)
        {
            TelemetryScriptBlobEvent blob = _scriptBlobs[i];
            if (blob.Sequence > currentWatermark)
            {
                break;
            }

            int blobBytes = string.IsNullOrEmpty(blob.Content)
                ? 0
                : Math.Min(Encoding.UTF8.GetByteCount(blob.Content), TelemetryStreamProtocol.MaxScriptBlobUtf8Bytes);

            if (count >= TelemetryStreamProtocol.MaxScriptBlobsPerBatch
                || (count > 0 && totalUtf8Bytes + blobBytes > TelemetryStreamProtocol.MaxScriptBlobTotalUtf8BytesPerBatch))
            {
                return Math.Min(currentWatermark, lastIncludedSeq);
            }

            count++;
            totalUtf8Bytes += blobBytes;
            lastIncludedSeq = blob.Sequence;
        }

        return currentWatermark;
    }

    private long ComputeRegistryPageWatermarkLocked(long afterSequence, int maxItems, long currentWatermark)
    {
        int startIdx = _registryEvents.UpperBoundBySequence(afterSequence, static e => e.Sequence);
        int textChars = 0;
        long lastIncludedSeq = afterSequence;
        for (int i = startIdx; i < _registryEvents.Count; i++)
        {
            TelemetryRegistryEvent next = _registryEvents[i];
            if (next.Sequence > currentWatermark)
            {
                break;
            }

            textChars += next.KeyPath.Length + (next.ValueName?.Length ?? 0) + (next.ValueData?.Length ?? 0);
            if (i - startIdx == maxItems || (i > startIdx && textChars > MaxPageTextChars))
            {
                return lastIncludedSeq;
            }

            lastIncludedSeq = next.Sequence;
        }

        return currentWatermark;
    }

    private static long ComputeCategoryPageWatermark<T>(
        RingDeque<T> ring,
        Func<T, long> getSequence,
        long afterSequence,
        int maxItems,
        long currentWatermark)
    {
        if (ring.Count <= maxItems)
        {
            return currentWatermark;
        }

        int startIdx = ring.UpperBoundBySequence(afterSequence, getSequence);
        if (ring.Count - startIdx <= maxItems)
        {
            return currentWatermark;
        }

        long nthSequence = getSequence(ring[startIdx + maxItems - 1]);
        return Math.Min(currentWatermark, nthSequence);
    }

    private static List<T> SliceRingRange<T>(
        RingDeque<T> ring,
        Func<T, long> getSequence,
        long afterSequence,
        long pageWatermark)
    {
        int startIdx = ring.UpperBoundBySequence(afterSequence, getSequence);
        if (startIdx >= ring.Count)
        {
            return [];
        }

        int endIdx = ring.UpperBoundBySequence(pageWatermark, getSequence);
        int count = endIdx - startIdx;
        if (count <= 0)
        {
            return [];
        }

        var result = new List<T>(count);
        for (int i = startIdx; i < endIdx; i++)
        {
            result.Add(ring[i]);
        }

        return result;
    }

    private static List<T>? SliceRingRangeOrNull<T>(
        RingDeque<T> ring,
        Func<T, long> getSequence,
        long afterSequence,
        long pageWatermark)
    {
        int startIdx = ring.UpperBoundBySequence(afterSequence, getSequence);
        if (startIdx >= ring.Count)
        {
            return null;
        }

        int endIdx = ring.UpperBoundBySequence(pageWatermark, getSequence);
        int count = endIdx - startIdx;
        if (count <= 0)
        {
            return null;
        }

        var result = new List<T>(count);
        for (int i = startIdx; i < endIdx; i++)
        {
            result.Add(ring[i]);
        }

        return result;
    }

    private static void TrimRingUpToSequence<T>(
        RingDeque<T> ring,
        Func<T, long> getSequence,
        long ackedSequence)
    {
        if (ring.Count == 0 || ackedSequence <= 0)
        {
            return;
        }

        int removeCount = ring.UpperBoundBySequence(ackedSequence, getSequence);
        if (removeCount > 0)
        {
            _ = ring.TrimFront(removeCount);
        }
    }

    private List<TelemetryFileEvent> ReadFilePageLocked(long afterSequence, int limit, ref long pageWatermark)
    {
        int changeIdx = _fileEvents.UpperBoundBySequence(afterSequence, static e => e.Sequence);
        int readIdx = _fileReadEvents.UpperBoundBySequence(afterSequence, static e => e.Sequence);
        int remainingChanges = _fileEvents.Count - changeIdx;
        int remainingReads = _fileReadEvents.Count - readIdx;
        int maxPossible = Math.Min(remainingChanges + remainingReads, limit);
        if (maxPossible <= 0)
        {
            return [];
        }

        var files = new List<TelemetryFileEvent>(maxPossible);
        int textChars = 0;
        while (changeIdx < _fileEvents.Count || readIdx < _fileReadEvents.Count)
        {
            bool hasChange = changeIdx < _fileEvents.Count;
            bool hasRead = readIdx < _fileReadEvents.Count;
            bool nextIsRead = hasRead
                && (!hasChange || _fileReadEvents[readIdx].Sequence < _fileEvents[changeIdx].Sequence);
            TelemetryFileEvent next = nextIsRead ? _fileReadEvents[readIdx] : _fileEvents[changeIdx];
            if (next.Sequence > pageWatermark)
            {
                break;
            }

            textChars += next.Path.Length + (next.OldPath?.Length ?? 0);
            if (files.Count == limit || (files.Count > 0 && textChars > MaxPageTextChars))
            {
                pageWatermark = files[^1].Sequence;
                break;
            }

            files.Add(next);
            if (nextIsRead)
            {
                readIdx++;
            }
            else
            {
                changeIdx++;
            }
        }

        return files;
    }

    // A partial page must not acknowledge later process starts ahead of the operations
    // that led to them. Both polling and normal streaming enforce this revision rule.
    private long? LimitProcessPageLocked(
        long watermark,
        List<TelemetryFileEvent> files,
        List<TelemetryRegistryEvent> registry,
        List<TelemetryNetworkEvent> network,
        List<TelemetryApiEvent>? apiEvents,
        List<TelemetryStructuredEtwEvent>? structuredEtwEvents,
        List<TelemetryScriptBlobEvent>? scriptBlobs,
        ref IReadOnlyList<TelemetryProcessRecord> processes)
    {
        if (watermark >= _sequence || processes.Count == 0)
        {
            return _processRevision;
        }

        long through = 0;
        for (int i = 0; i < files.Count; i++)
        {
            through = Math.Max(through, files[i].TimestampUtc.UtcTicks);
        }

        for (int i = 0; i < registry.Count; i++)
        {
            through = Math.Max(through, registry[i].TimestampUtc.UtcTicks);
        }

        for (int i = 0; i < network.Count; i++)
        {
            through = Math.Max(through, network[i].TimestampUtc.UtcTicks);
        }

        if (apiEvents is not null)
        {
            for (int i = 0; i < apiEvents.Count; i++)
            {
                through = Math.Max(through, apiEvents[i].TimestampUtc.UtcTicks);
            }
        }

        if (structuredEtwEvents is not null)
        {
            for (int i = 0; i < structuredEtwEvents.Count; i++)
            {
                through = Math.Max(through, structuredEtwEvents[i].TimestampUtc.UtcTicks);
            }
        }

        if (scriptBlobs is not null)
        {
            for (int i = 0; i < scriptBlobs.Count; i++)
            {
                through = Math.Max(through, scriptBlobs[i].TimestampUtc.UtcTicks);
            }
        }

        int count = processes.Count;
        while (count > 0 && processes[count - 1].StartedAtUtc.UtcTicks > through)
        {
            count--;
        }

        if (count == processes.Count)
        {
            return _processRevision;
        }

        processes = _cachedSortedProcesses[..count];
        return null;
    }

    // Signal cursors are contiguous. Defer non-critical hook signals until their actors arrive,
    // while never delaying any Critical alert or creating gaps in signal sequence acks.
    private static void HoldHookSuffix(
        ref List<TelemetrySecuritySignal>? signals,
        long floor,
        ref long highest)
    {
        if (signals is not { Count: > 0 })
        {
            return;
        }

        int firstHookIdx = -1;
        for (int i = 0; i < signals.Count; i++)
        {
            TelemetrySecuritySignal sig = signals[i];
            if (sig.Severity == TelemetrySignalSeverity.Critical)
            {
                return;
            }

            if (firstHookIdx < 0 && sig.Source == TelemetrySource.UserApiHook)
            {
                firstHookIdx = i;
            }
        }

        if (firstHookIdx < 0)
        {
            return;
        }

        highest = firstHookIdx == 0 ? floor : signals[firstHookIdx - 1].Sequence;
        if (firstHookIdx == 0)
        {
            signals = null;
        }
        else
        {
            signals.RemoveRange(firstHookIdx, signals.Count - firstHookIdx);
        }
    }

    public void Dispose()
    {
        // Before the flag goes up, because no signal is recorded afterwards.
        FlushHeldAgentOpens();

        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        DisposeHeldAgentOpenTimer();
        Volatile.Write(ref _telemetryEnabled, 0);

        lock (_etwLifecycleLock)
        {
            StopEtwSessionCore();
            DisposeUnmanagedRingsLocked();
            _started = false;
        }

        _trackedPidBitmap.ClearAll();
        _pathNormalizer.Clear();

        SignalActiveTrackedZero();
        SignalStreamWakeup();
        _activeZeroWakeup.Dispose();
        _streamWakeup.Dispose();
        _urgentStreamWakeup.Dispose();
        _correlatorWakeEvent.Dispose();
    }

    public void AddExcludedInfraPid(int processId)
    {
        if (processId <= 0 || processId == _currentProcessId || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (_excludedInfraPids.TryAdd(processId, 0L))
        {
            _ = Interlocked.Increment(ref _excludedInfraPidCount);
        }
        else
        {
            _excludedInfraPids[processId] = 0L;
        }

        lock (_stateLock)
        {
            _ = _aliveTrackedPids.Remove(processId);
            _ = _headlessExecTrackedPids.Remove(processId);
            _ = _recentlyExitedHeadlessExecPids.Remove(processId);
            _ = _trackedPids.Remove(processId);
            RemoveTrackedPid(processId);
            _ = _explorerPids.Remove(processId);
            _ = _packageByPid.Remove(processId);
            _ = _pendingBreakawayHints.Remove(processId);
            _ = _knownUntrackedMetadata.Remove(processId);
            if (_activeInstanceKeyByPid.Remove(processId, out ulong activeKey))
            {
                _ = _processesByInstanceKey.Remove(activeKey);
                _processesDirty = true;
            }

            _ = _activeStartKeyByPid.Remove(processId);
        }
    }

    public void RemoveExcludedInfraPid(int processId)
    {
        if (processId <= 0)
        {
            return;
        }

        // Retain the exited infra PID for a 5-second grace TTL so delayed ETW buffer flushes
        // (such as PowerShell EID 4104 from Defender sync helpers) never self-trigger telemetry.
        if (_excludedInfraPids.ContainsKey(processId))
        {
            _excludedInfraPids[processId] = Stopwatch.GetTimestamp();
        }
    }

    private void PruneExpiredExcludedInfraPids()
    {
        if (Volatile.Read(ref _excludedInfraPidCount) == 0)
        {
            return;
        }

        foreach (KeyValuePair<int, long> entry in _excludedInfraPids)
        {
            if (entry.Value != 0L && Stopwatch.GetElapsedTime(entry.Value) >= s_excludedInfraPidGracePeriod)
            {
                if (_excludedInfraPids.TryRemove(entry))
                {
                    _ = Interlocked.Decrement(ref _excludedInfraPidCount);
                }
            }
        }
    }

    public void AddExcludedInfraProcessName(string? processNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(processNameOrPath) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string candidate = processNameOrPath.Trim().Trim('"');
        string fileName = Path.GetFileName(candidate);
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return;
        }

        string[] paths = HasFolder(candidate) && TryNormalizeImagePath(candidate, out string fullPath) ? [fullPath] : [];
        _ = _excludedInfraProcessNames.AddOrUpdate(
            fileName,
            paths,
            (_, known) => known.Length == 0 || paths.Length == 0
                ? []
                : known.Contains(paths[0], StringComparer.OrdinalIgnoreCase) ? known : [.. known, .. paths]);
    }

    /// <summary>
    /// Whether this is one of Sandvisor's own processes. A program that only copies the name is not.
    /// </summary>
    internal bool IsExcludedInfraProcessName(string? fileName, string? imagePath = null) =>
        !string.IsNullOrWhiteSpace(fileName)
        && _excludedInfraProcessNames.TryGetValue(fileName.Trim(), out string[]? paths)
        && (paths.Length == 0
            || !HasFolder(imagePath)
            || (TryNormalizeImagePath(imagePath, out string fullPath)
                && paths.Contains(fullPath, StringComparer.OrdinalIgnoreCase)));

    internal bool IsExcludedProcessId(int processId)
    {
        if (processId == _currentProcessId)
        {
            return true;
        }

        if (Volatile.Read(ref _excludedInfraPidCount) == 0)
        {
            return false;
        }

        if (!_excludedInfraPids.TryGetValue(processId, out long exitedTimestamp))
        {
            return false;
        }

        return exitedTimestamp == 0L
            || Stopwatch.GetElapsedTime(exitedTimestamp) < s_excludedInfraPidGracePeriod;
    }

    internal async Task WaitForActiveTrackedZeroAsync(
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        while (_activeZeroWakeup.Wait(0, CancellationToken.None))
        {
        }

        if (ActiveTrackedProcessCount == 0)
        {
            return;
        }

        _ = await _activeZeroWakeup.WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
    }

    internal async Task WaitForActiveNonExecTrackedZeroAsync(
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        while (_activeZeroWakeup.Wait(0, CancellationToken.None))
        {
        }

        if (ActiveNonExecTrackedProcessCount == 0)
        {
            return;
        }

        _ = await _activeZeroWakeup.WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
    }

    private int CountNonExecAliveTrackedPidsLocked()
    {
        if (_headlessExecTrackedPids.Count == 0)
        {
            return _aliveTrackedPids.Count;
        }

        int count = 0;
        foreach (int pid in _aliveTrackedPids)
        {
            if (!_headlessExecTrackedPids.Contains(pid))
            {
                count++;
            }
        }

        return count;
    }

    private static bool IsFileReadAction(string action) =>
        string.Equals(action, FileReadAction, StringComparison.OrdinalIgnoreCase)
        || string.Equals(action, "ReadRequested", StringComparison.OrdinalIgnoreCase);

    private bool TryResolveEventStartKeyLocked(
        int processId,
        ulong headerStartKey,
        out ulong processStartKey)
    {
        if (_activeStartKeyByPid.TryGetValue(processId, out ulong activeStartKey) && activeStartKey != 0ul)
        {
            if (headerStartKey != 0ul && headerStartKey != activeStartKey)
            {
                // Late ETW event from a prior process generation on a recycled PID.
                processStartKey = 0ul;
                return false;
            }

            processStartKey = activeStartKey;
            return true;
        }

        processStartKey = headerStartKey;
        return true;
    }

    internal void RecordFileEvent(
        string action,
        string rawPath,
        int processId,
        long sizeBytes = 0,
        DateTimeOffset? timestampUtc = null,
        string? oldPath = null,
        bool coalesce = false,
        ulong headerStartKey = 0)
    {
        if (!IsTelemetryEnabled || !MayBeTrackedFileSource(processId) || string.IsNullOrWhiteSpace(rawPath))
        {
            return;
        }

        bool isDelete = string.Equals(action, "Deleted", StringComparison.OrdinalIgnoreCase);
        string normalizedPath = NormalizeDevicePath(rawPath);
        if (ShouldFilterNoisyFilePath(normalizedPath, isDelete))
        {
            return;
        }

        string? normalizedOldPath = null;
        if (!string.IsNullOrWhiteSpace(oldPath))
        {
            string candidateOld = NormalizeDevicePath(oldPath);
            if (!ShouldFilterNoisyFilePath(candidateOld)
                && !string.Equals(candidateOld, normalizedPath, StringComparison.OrdinalIgnoreCase))
            {
                normalizedOldPath = candidateOld;
            }
        }

        bool isRead = IsFileReadAction(action);
        bool isTier1SensitiveRead = isRead && IsTier1SensitiveCredentialReadPath(normalizedPath);
        bool canExtract = !isRead
            && (string.Equals(action, "Created", StringComparison.Ordinal)
                || string.Equals(action, "Modified", StringComparison.Ordinal)
                || string.Equals(action, "Renamed", StringComparison.Ordinal))
            && normalizedPath.Length >= 3
            && char.IsAsciiLetter(normalizedPath[0])
            && normalizedPath[1] == ':';

        string? processName = IsTrackedFileSource(processId, headerStartKey)
            ? ResolveFileSourceName(processId, headerStartKey)
            : null;
        DateTimeOffset timestamp = timestampUtc ?? DateTimeOffset.UtcNow;

        int pending = 0;
        lock (_stateLock)
        {
            ulong processStartKey = headerStartKey;
            if (!TryFindEndedProcess(processId, headerStartKey, out EndedProcess ended)
                && (!_trackedPidSet.ContainsKey(processId)
                    || !TryResolveEventStartKeyLocked(processId, headerStartKey, out processStartKey)))
            {
                // Start keys only grow. A higher one is a later process with the same ID, which is not tracked, and
                // where a key is missing, the time tells the same. Anything else may be a change made by a tracked
                // process that is known no longer.
                if (!isRead
                    && ended.EndedTimestamp != 0L
                    && (headerStartKey == 0ul || ended.ProcessStartKey == 0ul
                        ? timestamp <= ended.EndedAtUtc
                        : headerStartKey < ended.ProcessStartKey))
                {
                    _fileMutationDroppedTotal++;
                }

                return;
            }

            if (coalesce && !ShouldEmitFileActionLocked(
                new FileActionThrottleKey(processId, processStartKey, action, normalizedPath, sizeBytes > 0),
                timestamp.UtcTicks))
            {
                return;
            }

            // Pre-sequence Tier 2 admission shedding: reject normal FileRead strictly BEFORE assigning
            // a global _sequence number so backpressure/high-water never punches sequence holes.
            // Tier-1 credential hive / shadow-copy SAM/SYSTEM/SECURITY/ntds.dit reads bypass shedding
            // and enter the Tier-1 _fileEvents ring so they are never evicted by normal read churn.
            if (isRead && !isTier1SensitiveRead && ShouldShedTier2Locked(_fileReadEvents))
            {
                _fileReadDroppedTotal++;
                return;
            }

            if (canExtract)
            {
                TryAutoWatchDroppedExecutableLocked(normalizedPath);
                TryRecordScheduledTaskFileTouchLocked(processId, normalizedPath);
            }

            long seq = ++_sequence;
            RingDeque<TelemetryFileEvent> targetRing = (isRead && !isTier1SensitiveRead) ? _fileReadEvents : _fileEvents;
            bool evicted = targetRing.EnqueueEvicting(new TelemetryFileEvent(
                Sequence: seq,
                TimestampUtc: timestamp,
                Action: action,
                Path: normalizedPath,
                ProcessName: processName,
                ProcessId: processId,
                SizeBytes: Math.Max(0L, sizeBytes),
                Sha256: null,
                CanExtract: canExtract,
                Source: TelemetrySource.LiveKernel,
                OldPath: normalizedOldPath,
                ProcessStartKey: processStartKey));

            if (evicted)
            {
                if (isRead && !isTier1SensitiveRead)
                {
                    _fileReadDroppedTotal++;
                }
                else
                {
                    _fileMutationDroppedTotal++;
                }
            }
            else
            {
                pending = Interlocked.Increment(ref _pendingStreamEventsCount);
            }
        }

        if (isTier1SensitiveRead || pending >= StreamFlushBatchSizeThreshold)
        {
            SignalBulkStreamWakeup();
        }
    }

    internal void RecordRegistryEvent(
        string action,
        string rawKeyPath,
        string? valueName,
        string? valueData,
        int processId,
        DateTimeOffset? timestampUtc = null,
        ulong headerStartKey = 0,
        long dataSizeBytes = 0)
    {
        if (!IsTelemetryEnabled
            || processId <= 0
            || IsExcludedProcessId(processId)
            || !_trackedPidSet.ContainsKey(processId)
            || string.IsNullOrWhiteSpace(rawKeyPath))
        {
            return;
        }

        string normalizedKey = NormalizeRegistryPath(rawKeyPath);
        if (string.IsNullOrWhiteSpace(normalizedKey))
        {
            return;
        }

        bool isPersistence = IsPersistenceRegistryPath(normalizedKey);
        string? processName = ResolveProcessName(processId);
        DateTimeOffset timestamp = timestampUtc ?? DateTimeOffset.UtcNow;

        int pending = 0;
        lock (_stateLock)
        {
            if (!TryResolveEventStartKeyLocked(processId, headerStartKey, out ulong processStartKey))
            {
                return;
            }

            if (isPersistence
                && (string.Equals(action, "CreateKey", StringComparison.Ordinal)
                    || string.Equals(action, "SetValue", StringComparison.Ordinal)))
            {
                TryRecordBreakawayRegistryTouchLocked(processId, normalizedKey, timestamp);
            }

            long seq = ++_sequence;
            bool evicted = _registryEvents.EnqueueEvicting(new TelemetryRegistryEvent(
                Sequence: seq,
                TimestampUtc: timestamp,
                Action: action,
                KeyPath: normalizedKey,
                ValueName: string.IsNullOrEmpty(valueName) ? null : valueName,
                ValueData: valueData,
                ProcessName: processName,
                ProcessId: processId,
                IsPersistence: isPersistence,
                Source: TelemetrySource.LiveKernel,
                ProcessStartKey: processStartKey,
                DataSizeBytes: Math.Max(0L, dataSizeBytes)));

            if (evicted)
            {
                _registryDroppedTotal++;
            }
            else
            {
                pending = Interlocked.Increment(ref _pendingStreamEventsCount);
            }
        }

        if (pending >= StreamFlushBatchSizeThreshold)
        {
            SignalBulkStreamWakeup();
        }

        if (string.Equals(action, "SetValue", StringComparison.Ordinal))
        {
            InspectDotNetEtwTamperRegistryValue(
                processId,
                normalizedKey,
                valueName,
                valueData,
                timestamp);
        }
    }

    internal void RecordNetworkEvent(
        string protocol,
        string remoteEndpoint,
        ushort remotePort,
        int processId,
        long bytesSent = 0,
        DateTimeOffset? timestampUtc = null,
        ulong headerStartKey = 0,
        ushort sourcePort = 0,
        string? outcome = null)
    {
        if (!IsTelemetryEnabled
            || processId <= 0
            || IsExcludedProcessId(processId)
            || !_trackedPidSet.ContainsKey(processId)
            || string.IsNullOrWhiteSpace(remoteEndpoint))
        {
            return;
        }

        _ = _dnsCache.TryGetValue(remoteEndpoint, out string? domainName);
        string? processName = ResolveProcessName(processId);
        DateTimeOffset timestamp = timestampUtc ?? DateTimeOffset.UtcNow;

        int pending = 0;
        lock (_stateLock)
        {
            if (!TryResolveEventStartKeyLocked(processId, headerStartKey, out ulong processStartKey))
            {
                return;
            }

            long seq = ++_sequence;
            bool evicted = _networkEvents.EnqueueEvicting(new TelemetryNetworkEvent(
                Sequence: seq,
                TimestampUtc: timestamp,
                Protocol: protocol,
                RemoteEndpoint: remoteEndpoint,
                DomainName: domainName,
                RemotePort: remotePort,
                ProcessName: processName,
                ProcessId: processId,
                IsBlocked: false,
                BytesSent: Math.Max(0L, bytesSent),
                Source: TelemetrySource.LiveKernel,
                ProcessStartKey: processStartKey,
                SourcePort: sourcePort,
                Outcome: outcome));

            if (evicted)
            {
                _networkDroppedTotal++;
            }
            else
            {
                pending = Interlocked.Increment(ref _pendingStreamEventsCount);
            }
        }

        if (pending >= StreamFlushBatchSizeThreshold)
        {
            SignalBulkStreamWakeup();
        }
    }

    internal void RecordStructuredEtwEvent(
        TelemetryStructuredEtwKind kind,
        int processId,
        ulong headerStartKey,
        string? processName,
        string? action,
        string? target,
        string? detail,
        DateTimeOffset timestampUtc,
        string? extra = null,
        int targetProcessId = 0,
        ulong targetProcessStartKey = 0,
        uint flags = 0,
        ushort auxPort = 0,
        byte signatureLevel = 0,
        byte signatureType = 0,
        bool wakeImmediately = false)
    {
        if (!IsTelemetryEnabled || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (processId > 4 && IsExcludedProcessId(processId))
        {
            return;
        }

        string? resolvedName = processName ?? (processId > 4 ? ResolveProcessName(processId) : null);
        int pending = 0;
        lock (_stateLock)
        {
            ulong effectiveStartKey = headerStartKey;
            if (processId > 4 && effectiveStartKey == 0ul && _activeStartKeyByPid.TryGetValue(processId, out ulong activeKey))
            {
                effectiveStartKey = activeKey;
            }

            long seq = ++_sequence;
            bool evicted = _structuredEtwEvents.EnqueueEvicting(new TelemetryStructuredEtwEvent(
                Sequence: seq,
                TimestampUtc: timestampUtc,
                Kind: kind,
                ProcessId: processId,
                ProcessStartKey: effectiveStartKey,
                ProcessName: resolvedName,
                Action: action,
                Target: target,
                Detail: detail,
                Extra: extra,
                TargetProcessId: targetProcessId,
                TargetProcessStartKey: targetProcessStartKey,
                Flags: flags,
                AuxPort: auxPort,
                SignatureLevel: signatureLevel,
                SignatureType: signatureType));

            if (!evicted)
            {
                pending = Interlocked.Increment(ref _pendingStreamEventsCount);
            }
        }

        if (wakeImmediately || pending >= StreamFlushBatchSizeThreshold)
        {
            SignalBulkStreamWakeup();
        }
    }

    internal void RecordScriptBlobEvent(
        TelemetryScriptBlobKind kind,
        int processId,
        ulong headerStartKey,
        string? processName,
        string? scriptId,
        string? contentHashHex,
        string? pathOrAppName,
        string content,
        bool isTruncated,
        DateTimeOffset timestampUtc)
    {
        if (!IsTelemetryEnabled
            || Volatile.Read(ref _disposed) != 0
            || string.IsNullOrEmpty(content))
        {
            return;
        }

        if (processId > 4 && IsExcludedProcessId(processId))
        {
            return;
        }

        string? resolvedName = processName ?? (processId > 4 ? ResolveProcessName(processId) : null);
        lock (_stateLock)
        {
            ulong effectiveStartKey = headerStartKey;
            if (processId > 4 && effectiveStartKey == 0ul && _activeStartKeyByPid.TryGetValue(processId, out ulong activeKey))
            {
                effectiveStartKey = activeKey;
            }

            long seq = ++_sequence;
            bool evicted = _scriptBlobs.EnqueueEvicting(new TelemetryScriptBlobEvent(
                Sequence: seq,
                TimestampUtc: timestampUtc,
                Kind: kind,
                ProcessId: processId,
                ProcessStartKey: effectiveStartKey,
                ProcessName: resolvedName,
                ScriptId: scriptId,
                ContentHashHex: contentHashHex,
                PathOrAppName: pathOrAppName,
                Content: content,
                IsTruncated: isTruncated));

            if (!evicted)
            {
                _ = Interlocked.Increment(ref _pendingStreamEventsCount);
            }
        }

        SignalBulkStreamWakeup();
    }

    internal void RecordDnsResolution(string? queryName, string? queryResults)
    {
        if (!IsTelemetryEnabled || string.IsNullOrWhiteSpace(queryName) || string.IsNullOrWhiteSpace(queryResults))
        {
            return;
        }

        string cleanDomain = queryName.Trim().TrimEnd('.');
        if (string.IsNullOrEmpty(cleanDomain))
        {
            return;
        }

        IReadOnlyList<string> addresses = ParseDnsQueryResultAddresses(queryResults);
        if (addresses.Count == 0)
        {
            return;
        }

        if (_dnsCache.Count >= MaxDnsCacheEntries)
        {
            _dnsCache.Clear();
        }

        for (int i = 0; i < addresses.Count; i++)
        {
            _dnsCache[addresses[i]] = cleanDomain;
        }
    }

    private static readonly string[] s_dotNetEtwTamperEnvNames =
    [
        "COMPlus_ETWEnabled",
        "DOTNET_ETWEnabled",
        "DOTNET_EnableDiagnostics",
        "COMPlus_EnableDiagnostics",
    ];

    internal static bool TryFindDotNetEtwTamperInEnvironmentBlock(
        ReadOnlySpan<char> envBlock,
        out string? matchedEntry)
    {
        matchedEntry = null;
        int pos = 0;
        while (pos < envBlock.Length)
        {
            int relEnd = envBlock[pos..].IndexOf('\0');
            if (relEnd == 0)
            {
                // Double-NUL marks end of Windows environment block.
                break;
            }

            ReadOnlySpan<char> entry = relEnd > 0
                ? envBlock.Slice(pos, relEnd)
                : envBlock[pos..];
            pos = relEnd > 0 ? pos + relEnd + 1 : envBlock.Length;

            int eq = entry.IndexOf('=');
            if (eq <= 0 || eq + 1 >= entry.Length)
            {
                continue;
            }

            ReadOnlySpan<char> key = entry[..eq].Trim();
            ReadOnlySpan<char> val = entry[(eq + 1)..].Trim();
            if (!IsDotNetEtwDisableValue(val))
            {
                continue;
            }

            for (int i = 0; i < s_dotNetEtwTamperEnvNames.Length; i++)
            {
                if (key.Equals(s_dotNetEtwTamperEnvNames[i].AsSpan(), StringComparison.OrdinalIgnoreCase))
                {
                    matchedEntry = new string(entry.Length > 256 ? entry[..256] : entry);
                    return true;
                }
            }
        }

        return false;
    }

    internal void InspectDotNetEtwTamperCommandLine(
        int processId,
        ulong processStartKey,
        string? imageName,
        string? commandLine,
        DateTimeOffset timestampUtc)
    {
        if (processId <= 4
            || IsExcludedProcessId(processId)
            || string.IsNullOrWhiteSpace(commandLine))
        {
            return;
        }

        ReadOnlySpan<char> cmdSpan = commandLine.AsSpan();
        for (int i = 0; i < s_dotNetEtwTamperEnvNames.Length; i++)
        {
            ReadOnlySpan<char> varName = s_dotNetEtwTamperEnvNames[i].AsSpan();
            int searchStart = 0;
            while (searchStart < cmdSpan.Length)
            {
                int relIdx = cmdSpan[searchStart..].IndexOf(varName, StringComparison.OrdinalIgnoreCase);
                if (relIdx < 0)
                {
                    break;
                }

                int idx = searchStart + relIdx;
                int afterName = idx + varName.Length;
                searchStart = afterName;

                // Require left and right identifier boundaries so prefixes/suffixes like
                // MY_COMPlus_ETWEnabled=0 do not false-positive.
                if (idx > 0 && (char.IsAsciiLetterOrDigit(cmdSpan[idx - 1]) || cmdSpan[idx - 1] == '_'))
                {
                    continue;
                }

                if (afterName < cmdSpan.Length
                    && (char.IsAsciiLetterOrDigit(cmdSpan[afterName]) || cmdSpan[afterName] == '_'))
                {
                    continue;
                }

                ReadOnlySpan<char> tail = cmdSpan[afterName..];

                // Skip optional closing quote ('"' / '\''), whitespace, optional separator ('=', ',', ':'),
                // whitespace, and optional opening quote ('"' / '\'').
                if (!tail.IsEmpty && tail[0] is '"' or '\'')
                {
                    tail = tail[1..];
                }

                tail = tail.TrimStart();
                if (!tail.IsEmpty && tail[0] is '=' or ',' or ':')
                {
                    tail = tail[1..].TrimStart();
                }

                if (!tail.IsEmpty && tail[0] is '"' or '\'')
                {
                    tail = tail[1..];
                }

                if (tail.IsEmpty)
                {
                    continue;
                }

                int tokenEnd = 0;
                while (tokenEnd < tail.Length
                    && !char.IsWhiteSpace(tail[tokenEnd])
                    && tail[tokenEnd] is not ('"' or '\'' or '&' or '|' or ';' or ')' or '}' or ',' or '\r' or '\n'))
                {
                    tokenEnd++;
                }

                if (tokenEnd == 0)
                {
                    continue;
                }

                if (IsDotNetEtwDisableValue(tail[..tokenEnd]))
                {
                    EmitDotNetEtwTamperedSignal(
                        processId,
                        processStartKey,
                        imageName,
                        detail: commandLine.Length > 512 ? commandLine[..512] : commandLine,
                        timestampUtc);
                    return;
                }
            }
        }
    }

    internal void InspectDotNetEtwTamperRegistryValue(
        int processId,
        string normalizedKeyPath,
        string? valueName,
        string? valueData,
        DateTimeOffset timestampUtc)
    {
        if (processId <= 4
            || IsExcludedProcessId(processId)
            || string.IsNullOrWhiteSpace(valueName)
            || string.IsNullOrWhiteSpace(valueData)
            || !IsDotNetEtwDisableValue(valueData.AsSpan().Trim()))
        {
            return;
        }

        string trimmedName = valueName.Trim();
        bool matched = false;
        for (int i = 0; i < s_dotNetEtwTamperEnvNames.Length; i++)
        {
            if (string.Equals(trimmedName, s_dotNetEtwTamperEnvNames[i], StringComparison.OrdinalIgnoreCase))
            {
                matched = true;
                break;
            }
        }

        if (!matched
            && string.Equals(trimmedName, "ETWEnabled", StringComparison.OrdinalIgnoreCase)
            && normalizedKeyPath.Contains(".NETFramework", StringComparison.OrdinalIgnoreCase))
        {
            matched = true;
        }

        if (matched)
        {
            ulong startKey = ResolveActiveStartKey(processId);
            EmitDotNetEtwTamperedSignal(
                processId,
                startKey,
                imageName: null,
                detail: string.Concat(normalizedKeyPath, "\\", trimmedName, "=", valueData.Trim()),
                timestampUtc);
        }
    }

    private void EmitDotNetEtwTamperedSignal(
        int processId,
        ulong processStartKey,
        string? imageName,
        string detail,
        DateTimeOffset timestampUtc)
    {
        EmitTierASignal(
            processId,
            processStartKey,
            imageName ?? ResolveProcessName(processId),
            signalCode: "DotNetEtwTampered",
            category: "Integrity",
            severity: TelemetrySignalSeverity.Critical,
            score: 92,
            summary: "Detected tampering of .NET CLR ETW telemetry configuration.",
            detail: detail,
            timestampUtc,
            isUrgent: true);
    }

    private static bool IsDotNetEtwDisableValue(ReadOnlySpan<char> value)
    {
        ReadOnlySpan<char> token = value.Trim();

        while (token.Length > 0 && token[0] is '"' or '\'')
        {
            token = token[1..].TrimStart();
        }

        while (token.Length > 0 && token[^1] is '"' or '\'')
        {
            token = token[..^1].TrimEnd();
        }

        // Strip optional trailing parenthetical such as REG_DWORD/REG_QWORD "0x00000000 (0)".
        int spaceIdx = token.IndexOf(' ');
        if (spaceIdx >= 0)
        {
            token = token[..spaceIdx].TrimEnd("\"'".AsSpan());
        }

        if (token.IsEmpty)
        {
            return false;
        }

        if (token.Equals("false".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (token.Length >= 2 && token[0] == '0' && (token[1] is 'x' or 'X'))
        {
            token = token[2..];
            if (token.IsEmpty)
            {
                return false;
            }
        }

        for (int i = 0; i < token.Length; i++)
        {
            if (token[i] != '0')
            {
                return false;
            }
        }

        return true;
    }

    private static int CompareProcessRecordOrder(TelemetryProcessRecord left, TelemetryProcessRecord right)
    {
        int cmp = left.StartedAtUtc.CompareTo(right.StartedAtUtc);
        return cmp != 0 ? cmp : left.ProcessId.CompareTo(right.ProcessId);
    }

    private void TrackPendingIconPathLocked(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath)
            || _iconPngByPath.Count >= MaxIconCacheEntries
            || _attemptedIconPaths.Count >= MaxAttemptedIconPaths
            || _attemptedIconPaths.Contains(imagePath))
        {
            return;
        }

        _ = _pendingIconPaths.Add(imagePath);
    }

    private void SignalActiveTrackedZero()
    {
        try
        {
            _ = _activeZeroWakeup.Release();
        }
        catch (SemaphoreFullException)
        {
            // Already signaled.
        }
        catch (ObjectDisposedException)
        {
            // Collector already disposed.
        }
    }
}

internal static partial class KernelTelemetryLog
{
    [LoggerMessage(
        EventId = 5001,
        Level = LogLevel.Information,
        Message = "Kernel ETW telemetry session '{SessionName}' started.")]
    internal static partial void EtwStarted(ILogger logger, string sessionName);

    [LoggerMessage(
        EventId = 5002,
        Level = LogLevel.Debug,
        Message = "Kernel ETW telemetry session '{SessionName}' skipped due to insufficient privileges.")]
    internal static partial void EtwUnavailableInsufficientPrivileges(ILogger logger, string sessionName);

    [LoggerMessage(
        EventId = 5003,
        Level = LogLevel.Warning,
        Message = "StartTraceW failed for ETW session '{SessionName}' with Win32 status {Status}.")]
    internal static partial void EtwStartFailed(ILogger logger, string sessionName, uint status);

    [LoggerMessage(
        EventId = 5004,
        Level = LogLevel.Warning,
        Message = "EnableTraceEx2 failed for provider '{ProviderId}' with Win32 status {Status}.")]
    internal static partial void EtwProviderEnableFailed(ILogger logger, Guid providerId, uint status);

    [LoggerMessage(
        EventId = 5005,
        Level = LogLevel.Warning,
        Message = "OpenTraceW failed for ETW session '{SessionName}' with Win32 error {Error}.")]
    internal static partial void EtwOpenTraceFailed(ILogger logger, string sessionName, uint error);

    [LoggerMessage(
        EventId = 5006,
        Level = LogLevel.Debug,
        Message = "Optional ETW provider '{ProviderId}' unavailable or skipped (Win32 status {Status}).")]
    internal static partial void EtwOptionalProviderSkipped(ILogger logger, Guid providerId, uint status);
}

public sealed partial class KernelTelemetryCollector
{
    internal (string? ProcessName, ulong ProcessStartKey) TryGetHookProcessContext(
        int processId,
        ulong expectedStartKey = 0ul)
    {
        if (processId <= 0 || Volatile.Read(ref _disposed) != 0)
        {
            return (null, 0ul);
        }

        ulong activeStartKey = 0ul;
        string? knownNameByStartKey = null;
        lock (_stateLock)
        {
            _ = _activeStartKeyByPid.TryGetValue(processId, out activeStartKey);
            if (expectedStartKey != 0ul
                && _processesByInstanceKey.TryGetValue(expectedStartKey, out TelemetryProcessRecord? procRec)
                && !string.IsNullOrWhiteSpace(procRec.ImageName))
            {
                knownNameByStartKey = procRec.ImageName;
            }
        }

        if (expectedStartKey != 0ul)
        {
            if (knownNameByStartKey is not null)
            {
                return (knownNameByStartKey, expectedStartKey);
            }

            if (activeStartKey != 0ul && activeStartKey != expectedStartKey)
            {
                // PID was reused by a different process incarnation; do not return the other incarnation's cached name.
                return (null, expectedStartKey);
            }
        }

        string? processName = ResolveProcessName(processId);
        return (processName, activeStartKey != 0ul ? activeStartKey : expectedStartKey);
    }

    internal void RecordHookCapturedFileEvent(
        string action,
        string path,
        int processId,
        long sizeBytes,
        string? sha256,
        DateTimeOffset timestampUtc,
        ulong processStartKey = 0)
    {
        if (!IsTelemetryEnabled
            || Volatile.Read(ref _disposed) != 0
            || processId <= 0
            || IsExcludedProcessId(processId)
            || string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        string? processName = ResolveProcessName(processId);
        int pending = 0;
        lock (_stateLock)
        {
            ulong effectiveStartKey = processStartKey != 0ul
                ? processStartKey
                : (_activeStartKeyByPid.TryGetValue(processId, out ulong activeKey) ? activeKey : 0ul);
            long seq = ++_sequence;
            bool evicted = _fileEvents.EnqueueEvicting(new TelemetryFileEvent(
                Sequence: seq,
                TimestampUtc: timestampUtc,
                Action: action,
                Path: path,
                ProcessName: processName,
                ProcessId: processId,
                SizeBytes: Math.Max(0L, sizeBytes),
                Sha256: string.IsNullOrWhiteSpace(sha256) ? null : sha256,
                CanExtract: true,
                Source: TelemetrySource.UserApiHook,
                OldPath: null,
                ProcessStartKey: effectiveStartKey));

            if (evicted)
            {
                _fileMutationDroppedTotal++;
            }
            else
            {
                pending = Interlocked.Increment(ref _pendingStreamEventsCount);
            }
        }

        if (pending >= StreamFlushBatchSizeThreshold)
        {
            SignalBulkStreamWakeup();
        }
    }
}
