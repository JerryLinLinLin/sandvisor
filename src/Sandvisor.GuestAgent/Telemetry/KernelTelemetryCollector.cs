using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Models;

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

    private readonly record struct ServiceClientAttribution(
        int ClientProcessId,
        ulong ClientProcessStartKey,
        long Timestamp);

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

    private sealed class FileActionThrottleKeyComparer : IEqualityComparer<(int Pid, string Action, string Path)>
    {
        public bool Equals((int Pid, string Action, string Path) x, (int Pid, string Action, string Path) y) =>
            x.Pid == y.Pid
            && string.Equals(x.Action, y.Action, StringComparison.Ordinal)
            && string.Equals(x.Path, y.Path, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((int Pid, string Action, string Path) obj) =>
            HashCode.Combine(
                obj.Pid,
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
    public const int MaxDrainEventsPerCategory = 4_000;
    public const int MaxDrainIconsPerBatch = 128;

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
    private const int MaxRegistryValuePreviewChars = 512;
    private const long MaxValidFileTimeTicks = 2_650_467_743_999_999_999L;

    private static readonly TimeSpan s_exitedParentGracePeriod = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_etwPruneRateLimit = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan s_remoteThreadChildSuppressionWindow = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan s_breakawayAttributionWindow = TimeSpan.FromMinutes(2);

    private readonly string _sessionName;
    private readonly string _sysProcSessionName;
    private readonly string _bulkSessionName;
    private readonly string _watchdogSessionName;
    private readonly bool _enableEtwSession;
    private readonly int _currentProcessId;
    private readonly string? _currentProcessFileName;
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
    private readonly HashSet<int> _stoppedPids = [];
    private readonly Queue<int> _stoppedPidOrder = new();
    private readonly HashSet<int> _explorerPids = [];
    private readonly Dictionary<int, int> _allKnownParents = [];
    private readonly Dictionary<int, List<int>> _childrenByParent = [];
    private readonly Queue<int> _knownParentInsertionOrder = new();
    private readonly Dictionary<int, UntrackedProcessSnapshot> _knownUntrackedMetadata = [];
    private readonly Dictionary<int, long> _processStartTimestamps = [];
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
    private readonly ConcurrentDictionary<int, byte> _excludedInfraPids = new();
    private readonly ConcurrentDictionary<string, byte> _excludedInfraProcessNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, string?> _processNameCache = new();
    private readonly ConcurrentDictionary<string, string> _dnsCache = new(StringComparer.OrdinalIgnoreCase);

    // Single-threaded ETW consumer caches (reset only when ETW consumer thread is stopped).
    private readonly TwoGenerationCache<ulong, string> _fileObjects = new(MaxObjectPathCacheEntries);
    private readonly TwoGenerationCache<ulong, string> _fileKeys = new(MaxObjectPathCacheEntries);
    private readonly TwoGenerationCache<ulong, string> _registryKeyObjects = new(MaxObjectPathCacheEntries);
    private readonly TwoGenerationCache<(int Pid, string Action, string Path), long> _recentFileWriteTicks =
        new(MaxWriteCoalesceEntries, new FileActionThrottleKeyComparer());

    private readonly Queue<TelemetryFileEvent> _fileEvents = new();
    private readonly Queue<TelemetryRegistryEvent> _registryEvents = new();
    private readonly Queue<TelemetryNetworkEvent> _networkEvents = new();
    private readonly HashSet<string> _attemptedIconPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _pendingIconPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _iconPngByPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _sentIconPaths = new(StringComparer.OrdinalIgnoreCase);

    private IReadOnlyList<TelemetryProcessRecord> _cachedSortedProcesses = [];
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
        string? processPath = Environment.ProcessPath;
        _currentProcessFileName = string.IsNullOrWhiteSpace(processPath)
            ? null
            : Path.GetFileName(processPath);
        string? processDir = string.IsNullOrWhiteSpace(processPath)
            ? null
            : Path.GetDirectoryName(processPath);
        if (!string.IsNullOrWhiteSpace(processDir))
        {
            SetAgentDirectory(processDir);
        }

        if (!string.IsNullOrWhiteSpace(_currentProcessFileName))
        {
            _excludedInfraProcessNames[_currentProcessFileName] = 0;
        }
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
                    if (!rec.IsAlive || IsNoisyOrInfraProcess(rec.ImageName))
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
                while (_fileEvents.Count > 0 && _fileEvents.Peek().Sequence <= afterSequence)
                {
                    _ = _fileEvents.Dequeue();
                }

                while (_registryEvents.Count > 0 && _registryEvents.Peek().Sequence <= afterSequence)
                {
                    _ = _registryEvents.Dequeue();
                }

                while (_networkEvents.Count > 0 && _networkEvents.Peek().Sequence <= afterSequence)
                {
                    _ = _networkEvents.Dequeue();
                }

                while (_apiEvents.Count > 0 && _apiEvents.Peek().Sequence <= afterSequence)
                {
                    _ = _apiEvents.Dequeue();
                }

                if (_lastPolledSignalSequence > 0)
                {
                    while (_securitySignals.Count > 0 && _securitySignals.Peek().Sequence <= _lastPolledSignalSequence)
                    {
                        _ = _securitySignals.Dequeue();
                    }
                }
            }
            else if (!afterProcessRevision.HasValue)
            {
                _sentIconPaths.Clear();
            }

            EnsureSortedProcessesLocked();

            bool omitUnchangedProcesses = afterProcessRevision.HasValue
                && afterProcessRevision.Value == _processRevision;
            IReadOnlyList<TelemetryProcessRecord> processesToSend = omitUnchangedProcesses
                ? []
                : _cachedSortedProcesses;

            long pageWatermark = _sequence;
            pageWatermark = ComputeCategoryPageWatermark(_fileEvents, static e => e.Sequence, afterSequence, MaxDrainEventsPerCategory, pageWatermark);
            pageWatermark = ComputeCategoryPageWatermark(_registryEvents, static e => e.Sequence, afterSequence, MaxDrainEventsPerCategory, pageWatermark);
            pageWatermark = ComputeCategoryPageWatermark(_networkEvents, static e => e.Sequence, afterSequence, MaxDrainEventsPerCategory, pageWatermark);
            pageWatermark = ComputeCategoryPageWatermark(_apiEvents, static e => e.Sequence, afterSequence, MaxDrainEventsPerCategory, pageWatermark);

            var files = new List<TelemetryFileEvent>(Math.Min(_fileEvents.Count, MaxDrainEventsPerCategory));
            foreach (TelemetryFileEvent fileEvent in _fileEvents)
            {
                if (fileEvent.Sequence > afterSequence && fileEvent.Sequence <= pageWatermark)
                {
                    files.Add(fileEvent);
                }
            }

            var registry = new List<TelemetryRegistryEvent>(Math.Min(_registryEvents.Count, MaxDrainEventsPerCategory));
            foreach (TelemetryRegistryEvent regEvent in _registryEvents)
            {
                if (regEvent.Sequence > afterSequence && regEvent.Sequence <= pageWatermark)
                {
                    registry.Add(regEvent);
                }
            }

            var network = new List<TelemetryNetworkEvent>(Math.Min(_networkEvents.Count, MaxDrainEventsPerCategory));
            foreach (TelemetryNetworkEvent netEvent in _networkEvents)
            {
                if (netEvent.Sequence > afterSequence && netEvent.Sequence <= pageWatermark)
                {
                    network.Add(netEvent);
                }
            }

            List<TelemetryApiEvent>? apiEvents = null;
            if (_apiEvents.Count > 0)
            {
                foreach (TelemetryApiEvent apiEvent in _apiEvents)
                {
                    if (apiEvent.Sequence > afterSequence && apiEvent.Sequence <= pageWatermark)
                    {
                        apiEvents ??= new List<TelemetryApiEvent>(Math.Min(_apiEvents.Count, MaxDrainEventsPerCategory));
                        apiEvents.Add(apiEvent);
                    }
                }
            }

            List<TelemetrySecuritySignal>? signals = null;
            if (_securitySignals.Count > 0)
            {
                long signalFloor = afterSequence > 0 ? _lastPolledSignalSequence : 0L;
                long highestSignalSeq = signalFloor;
                foreach (TelemetrySecuritySignal sig in _securitySignals)
                {
                    if (sig.Sequence <= signalFloor)
                    {
                        continue;
                    }

                    signals ??= new List<TelemetrySecuritySignal>(Math.Min(_securitySignals.Count, MaxDrainEventsPerCategory));
                    signals.Add(sig);
                    if (sig.Sequence > highestSignalSeq)
                    {
                        highestSignalSeq = sig.Sequence;
                    }

                    if (signals.Count >= MaxDrainEventsPerCategory)
                    {
                        break;
                    }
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

            Dictionary<string, string>? iconsToSend = CollectUnsentIconsLocked();

            return new GuestTelemetryBatch(
                LastSequence: pageWatermark,
                Processes: processesToSend,
                Files: files,
                Registry: registry,
                Network: network,
                ProcessIconsBase64: iconsToSend,
                AgentInstanceId: string.IsNullOrWhiteSpace(agentInstanceId) ? null : agentInstanceId.Trim(),
                ProcessRevision: _processRevision,
                ApiEvents: apiEvents,
                SecuritySignals: signals,
                HealthMetrics: healthMetrics);
        }
    }

    private static long ComputeCategoryPageWatermark<T>(
        Queue<T> queue,
        Func<T, long> getSequence,
        long afterSequence,
        int maxItems,
        long currentWatermark)
    {
        if (queue.Count <= maxItems)
        {
            return currentWatermark;
        }

        int included = 0;
        long nthSequence = currentWatermark;
        foreach (T item in queue)
        {
            long seq = getSequence(item);
            if (seq <= afterSequence)
            {
                continue;
            }

            included++;
            if (included == maxItems)
            {
                nthSequence = seq;
            }
            else if (included > maxItems)
            {
                return Math.Min(currentWatermark, nthSequence);
            }
        }

        return currentWatermark;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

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

        _excludedInfraPids[processId] = 0;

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

        _ = _excludedInfraPids.TryRemove(processId, out _);
    }

    public void AddExcludedInfraProcessName(string? processNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(processNameOrPath) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string fileName = Path.GetFileName(processNameOrPath.Trim().Trim('"'));
        if (!string.IsNullOrWhiteSpace(fileName))
        {
            _excludedInfraProcessNames[fileName] = 0;
        }
    }

    public void RemoveExcludedInfraProcessName(string? processNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(processNameOrPath))
        {
            return;
        }

        string fileName = Path.GetFileName(processNameOrPath.Trim().Trim('"'));
        if (!string.IsNullOrWhiteSpace(fileName))
        {
            _ = _excludedInfraProcessNames.TryRemove(fileName, out _);
        }
    }

    internal bool IsExcludedInfraProcessName(string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return false;
        }

        string trimmed = fileName.Trim();
        return (!string.IsNullOrWhiteSpace(_currentProcessFileName)
                && string.Equals(trimmed, _currentProcessFileName, StringComparison.OrdinalIgnoreCase))
            || _excludedInfraProcessNames.ContainsKey(trimmed);
    }

    private bool IsExcludedProcessId(int processId) =>
        processId == _currentProcessId || _excludedInfraPids.ContainsKey(processId);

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

    internal void RecordFileEvent(
        string action,
        string rawPath,
        int processId,
        long sizeBytes = 0,
        DateTimeOffset? timestampUtc = null)
    {
        if (!IsTelemetryEnabled
            || processId <= 0
            || IsExcludedProcessId(processId)
            || !_trackedPidSet.ContainsKey(processId)
            || string.IsNullOrWhiteSpace(rawPath))
        {
            return;
        }

        string normalizedPath = NormalizeDevicePath(rawPath);
        if (ShouldFilterNoisyFilePath(normalizedPath))
        {
            return;
        }

        bool canExtract = (string.Equals(action, "Created", StringComparison.Ordinal)
                || string.Equals(action, "Modified", StringComparison.Ordinal)
                || string.Equals(action, "Renamed", StringComparison.Ordinal))
            && normalizedPath.Length >= 3
            && char.IsAsciiLetter(normalizedPath[0])
            && normalizedPath[1] == ':';

        string? processName = ResolveProcessName(processId);
        DateTimeOffset timestamp = timestampUtc ?? DateTimeOffset.UtcNow;

        int pending;
        lock (_stateLock)
        {
            if (canExtract)
            {
                TryAutoWatchDroppedExecutableLocked(normalizedPath);
                TryRecordScheduledTaskFileTouchLocked(processId, normalizedPath);
            }

            long seq = ++_sequence;
            EnqueueBounded(
                _fileEvents,
                new TelemetryFileEvent(
                    Sequence: seq,
                    TimestampUtc: timestamp,
                    Action: action,
                    Path: normalizedPath,
                    ProcessName: processName,
                    ProcessId: processId,
                    SizeBytes: Math.Max(0L, sizeBytes),
                    Sha256: null,
                    CanExtract: canExtract,
                    Source: TelemetrySource.LiveKernel));
            pending = Interlocked.Increment(ref _pendingStreamEventsCount);
        }

        if (pending >= StreamFlushBatchSizeThreshold)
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
        DateTimeOffset? timestampUtc = null)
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

        int pending;
        lock (_stateLock)
        {
            if (isPersistence
                && (string.Equals(action, "CreateKey", StringComparison.Ordinal)
                    || string.Equals(action, "SetValue", StringComparison.Ordinal)))
            {
                TryRecordBreakawayRegistryTouchLocked(processId, normalizedKey);
            }

            long seq = ++_sequence;
            EnqueueBounded(
                _registryEvents,
                new TelemetryRegistryEvent(
                    Sequence: seq,
                    TimestampUtc: timestamp,
                    Action: action,
                    KeyPath: normalizedKey,
                    ValueName: string.IsNullOrEmpty(valueName) ? null : valueName,
                    ValueData: valueData,
                    ProcessName: processName,
                    ProcessId: processId,
                    IsPersistence: isPersistence,
                    Source: TelemetrySource.LiveKernel));
            pending = Interlocked.Increment(ref _pendingStreamEventsCount);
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
        DateTimeOffset? timestampUtc = null)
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

        int pending;
        lock (_stateLock)
        {
            long seq = ++_sequence;
            EnqueueBounded(
                _networkEvents,
                new TelemetryNetworkEvent(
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
                    Source: TelemetrySource.LiveKernel));
            pending = Interlocked.Increment(ref _pendingStreamEventsCount);
        }

        if (pending >= StreamFlushBatchSizeThreshold)
        {
            SignalBulkStreamWakeup();
        }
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

    private static void EnqueueBounded<T>(Queue<T> queue, T item)
    {
        queue.Enqueue(item);
        while (queue.Count > MaxEventsPerCategory)
        {
            _ = queue.Dequeue();
        }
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
    internal (string? ProcessName, ulong ProcessStartKey) TryGetHookProcessContext(int processId)
    {
        if (processId <= 0 || Volatile.Read(ref _disposed) != 0)
        {
            return (null, 0ul);
        }

        string? processName = ResolveProcessName(processId);
        ulong startKey = 0ul;
        lock (_stateLock)
        {
            _ = _activeStartKeyByPid.TryGetValue(processId, out startKey);
        }

        return (processName, startKey);
    }

    internal void RecordHookCapturedFileEvent(
        string action,
        string path,
        int processId,
        long sizeBytes,
        string? sha256,
        DateTimeOffset timestampUtc)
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
        int pending;
        lock (_stateLock)
        {
            long seq = ++_sequence;
            EnqueueBounded(
                _fileEvents,
                new TelemetryFileEvent(
                    Sequence: seq,
                    TimestampUtc: timestampUtc,
                    Action: action,
                    Path: path,
                    ProcessName: processName,
                    ProcessId: processId,
                    SizeBytes: Math.Max(0L, sizeBytes),
                    Sha256: string.IsNullOrWhiteSpace(sha256) ? null : sha256,
                    CanExtract: true,
                    Source: TelemetrySource.UserApiHook));
            pending = Interlocked.Increment(ref _pendingStreamEventsCount);
        }

        if (pending >= StreamFlushBatchSizeThreshold)
        {
            SignalBulkStreamWakeup();
        }
    }
}
