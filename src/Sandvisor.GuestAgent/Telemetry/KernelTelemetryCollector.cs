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
        long CreationFileTime,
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

    private readonly record struct FileActionThrottleKey(
        int Pid, ulong StartKey, string Action, string Path, bool HasTransferSize);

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
    public const int MaxDrainEventsPerCategory = 4_000;
    public const int MaxDrainIconsPerBatch = 128;

    // A burst of optional reads must neither evict mutations nor fill a whole file page.
    internal const int MaxQueuedFileReads = MaxDrainEventsPerCategory / 2;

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
    private const int MaxRegistryValuePreviewChars = 512;
    private const long MaxValidFileTimeTicks = 2_650_467_743_999_999_999L;

    private static readonly TimeSpan s_exitedParentGracePeriod = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_etwPruneRateLimit = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan s_remoteThreadChildSuppressionWindow = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan s_breakawayAttributionWindow = TimeSpan.FromMinutes(2);

    private static readonly Lock s_deviceMapLock = new();
    private static readonly Dictionary<KernelTelemetryCollector, Dictionary<string, string>> s_explicitMountsByCollector = [];
    private static List<KeyValuePair<string, string>>? s_cachedDeviceMappings;
    private static long s_lastDeviceMapRefreshTimestamp;

    private readonly string _sessionName;
    private readonly bool _enableEtwSession;
    private readonly int _currentProcessId;
    private readonly string? _currentProcessFileName;
    private readonly ILogger<KernelTelemetryCollector>? _logger;
    private readonly Lock _stateLock = new();
    private readonly Lock _etwLifecycleLock = new();
    private readonly SemaphoreSlim _activeZeroWakeup = new(0, 1);

    private readonly Dictionary<string, string> _explicitMountMappings = new(StringComparer.OrdinalIgnoreCase);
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
    private readonly TwoGenerationCache<FileActionThrottleKey, long> _recentFileWriteTicks =
        new(MaxWriteCoalesceEntries, new FileActionThrottleKeyComparer());

    private readonly Queue<TelemetryFileEvent> _fileEvents = new();
    private readonly Queue<TelemetryFileEvent> _fileReadEvents = new();
    private readonly Queue<TelemetryRegistryEvent> _registryEvents = new();
    private readonly Queue<TelemetryNetworkEvent> _networkEvents = new();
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
    private ulong _consumerHandle = InvalidProcessTraceHandle;
    private Thread? _consumerThread;
    private bool _started;
    private int _telemetryEnabled = 1;
    private int _trackInteractiveShellChildren;
    private int _hasCommandLineWatchTargets;
    private int _recentSchtasksCreatorPid;
    private long _recentSchtasksTimestamp;
    private int _etwActive;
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
        _enableEtwSession = enableEtwSession;
        _currentProcessId = Environment.ProcessId;
        string? processPath = Environment.ProcessPath;
        _currentProcessFileName = string.IsNullOrWhiteSpace(processPath)
            ? null
            : Path.GetFileName(processPath);
        if (!string.IsNullOrWhiteSpace(_currentProcessFileName))
        {
            _excludedInfraProcessNames[_currentProcessFileName] = 0;
        }
    }

    public bool IsEtwSessionActive => Volatile.Read(ref _etwActive) != 0;

    public bool IsTelemetryEnabled => Volatile.Read(ref _telemetryEnabled) != 0;

    public bool TrackInteractiveShellChildren => Volatile.Read(ref _trackInteractiveShellChildren) != 0;

    public int ActiveTrackedProcessCount
    {
        get
        {
            lock (_stateLock)
            {
                PruneExitedTrackedProcessesLocked();
                return _aliveTrackedPids.Count;
            }
        }
    }

    public int ActiveNonExecTrackedProcessCount
    {
        get
        {
            lock (_stateLock)
            {
                PruneExitedTrackedProcessesLocked();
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

            _ = RefreshDeviceMappings();
            SeedLiveProcessesFromSnapshot();
            _started = StartEtwSessionCore();
        }
    }

    public void SetTelemetryEnabled(bool enabled) =>
        ConfigureTelemetry(enabled, captureFileReads: null, observeEventLogAccess: null);

    internal void ConfigureTelemetry(bool? telemetryEnabled, bool? captureFileReads, bool? observeEventLogAccess)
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
            bool enabled = telemetryEnabled ?? wasEnabled;
            bool previousReads = ReadsRequested;
            _captureFileReads = enabled && (captureFileReads ?? _captureFileReads);
            _observeEventLogAccess = enabled && (observeEventLogAccess ?? _observeEventLogAccess);
            if (wasEnabled == enabled)
            {
                if (enabled && previousReads != ReadsRequested && _started && IsEtwSessionActive)
                {
                    // Update just the file provider. A restart would discard the lineage and path caches.
                    EnableFileProvider(Volatile.Read(ref _sessionHandle));
                }
                if (enabled && !_started && _enableEtwSession)
                {
                    _ = RefreshDeviceMappings();
                    SeedLiveProcessesFromSnapshot();
                    _started = StartEtwSessionCore();
                }

                return;
            }

            lock (_stateLock)
            {
                ExpireExecExitsLocked(all: true);
                Volatile.Write(ref _telemetryEnabled, enabled ? 1 : 0);
            }

            if (!enabled)
            {
                StopEtwSessionCore();
                _started = false;
            }
            else if (_enableEtwSession)
            {
                _ = RefreshDeviceMappings();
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
        List<string>? pathsToExtract = null;
        lock (_stateLock)
        {
            ExpireExecExitsLocked();
            if (_pendingIconPaths.Count > 0
                && _iconPngByPath.Count < MaxIconCacheEntries
                && _attemptedIconPaths.Count < MaxAttemptedIconPaths)
            {
                foreach (string imagePath in _pendingIconPaths)
                {
                    if (_attemptedIconPaths.Contains(imagePath))
                    {
                        continue;
                    }

                    pathsToExtract ??= new List<string>(MaxIconExtractionsPerDrain);
                    pathsToExtract.Add(imagePath);
                    if (pathsToExtract.Count >= MaxIconExtractionsPerDrain
                        || _attemptedIconPaths.Count + pathsToExtract.Count >= MaxAttemptedIconPaths)
                    {
                        break;
                    }
                }

                if (pathsToExtract is not null)
                {
                    for (int i = 0; i < pathsToExtract.Count; i++)
                    {
                        _ = _pendingIconPaths.Remove(pathsToExtract[i]);
                    }
                }
                else
                {
                    _pendingIconPaths.Clear();
                }
            }
        }

        List<(string Path, string? PngBase64)>? extractedIcons = null;
        if (pathsToExtract is not null)
        {
            extractedIcons = new List<(string Path, string? PngBase64)>(pathsToExtract.Count);
            for (int i = 0; i < pathsToExtract.Count; i++)
            {
                string path = pathsToExtract[i];
                string? pngBase64 = ProcessIconExtractor.TryExtractIconPngBase64(path);
                extractedIcons.Add((path, pngBase64));
            }
        }

        lock (_stateLock)
        {
            if (extractedIcons is not null)
            {
                for (int i = 0; i < extractedIcons.Count; i++)
                {
                    (string path, string? pngBase64) = extractedIcons[i];
                    if (_attemptedIconPaths.Count < MaxAttemptedIconPaths)
                    {
                        _ = _attemptedIconPaths.Add(path);
                    }

                    if (!string.IsNullOrEmpty(pngBase64) && _iconPngByPath.Count < MaxIconCacheEntries)
                    {
                        _ = _iconPngByPath.TryAdd(path, pngBase64);
                    }
                }
            }

            PruneExitedTrackedProcessesLocked();

            if (afterSequence > 0)
            {
                while (_fileEvents.Count > 0 && _fileEvents.Peek().Sequence <= afterSequence)
                {
                    _ = _fileEvents.Dequeue();
                }

                while (_fileReadEvents.Count > 0 && _fileReadEvents.Peek().Sequence <= afterSequence)
                {
                    _ = _fileReadEvents.Dequeue();
                }

                while (_registryEvents.Count > 0 && _registryEvents.Peek().Sequence <= afterSequence)
                {
                    _ = _registryEvents.Dequeue();
                }

                while (_networkEvents.Count > 0 && _networkEvents.Peek().Sequence <= afterSequence)
                {
                    _ = _networkEvents.Dequeue();
                }
            }
            else if (!afterProcessRevision.HasValue)
            {
                _sentIconPaths.Clear();
            }

            if (_processesDirty)
            {
                var sorted = new TelemetryProcessRecord[_processesByInstanceKey.Count];
                int index = 0;
                foreach (TelemetryProcessRecord record in _processesByInstanceKey.Values)
                {
                    sorted[index++] = record;
                }

                Array.Sort(sorted, CompareProcessRecordOrder);
                _cachedSortedProcesses = sorted;
                _processesDirty = false;
                if (_processRevision > 0 || sorted.Length > 0)
                {
                    _processRevision++;
                }
            }

            bool omitUnchangedProcesses = afterProcessRevision.HasValue
                && afterProcessRevision.Value == _processRevision;
            TelemetryProcessRecord[] processesToSend = omitUnchangedProcesses
                ? []
                : _cachedSortedProcesses;

            long pageWatermark = _sequence;
            pageWatermark = ComputeCategoryPageWatermark(_registryEvents, static e => e.Sequence, afterSequence, MaxDrainEventsPerCategory, pageWatermark);
            pageWatermark = ComputeCategoryPageWatermark(_networkEvents, static e => e.Sequence, afterSequence, MaxDrainEventsPerCategory, pageWatermark);

            List<TelemetryFileEvent> files = ReadFilePageLocked(ref pageWatermark);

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

            long? processRevision = _processRevision;
            if (pageWatermark < _sequence && processesToSend.Length > 0)
            {
                // The host inserts starts before the first operation at or after their
                // timestamp. Defer the remaining starts so the next page's writes can
                // precede a launch. A partial snapshot must not acknowledge its revision.
                long through = LatestOperationTicks(files, registry, network);
                int count = processesToSend.Length;
                while (count > 0 && processesToSend[count - 1].StartedAtUtc.UtcTicks > through)
                {
                    count--;
                }
                if (count < processesToSend.Length)
                {
                    processesToSend = _cachedSortedProcesses[..count];
                    processRevision = null;
                }
            }

            Dictionary<string, string>? iconsToSend = null;
            if (_iconPngByPath.Count > 0)
            {
                foreach (KeyValuePair<string, string> entry in _iconPngByPath)
                {
                    if (iconsToSend is { Count: >= MaxDrainIconsPerBatch })
                    {
                        break;
                    }

                    if (_sentIconPaths.Add(entry.Key))
                    {
                        iconsToSend ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        iconsToSend[entry.Key] = entry.Value;
                    }
                }
            }

            return new GuestTelemetryBatch(
                LastSequence: pageWatermark,
                Processes: processesToSend,
                Files: files,
                Registry: registry,
                Network: network,
                ProcessIconsBase64: iconsToSend is { Count: > 0 } ? iconsToSend : null,
                AgentInstanceId: string.IsNullOrWhiteSpace(agentInstanceId) ? null : agentInstanceId.Trim(),
                ProcessRevision: processRevision);
        }
    }

    private static long LatestOperationTicks(
        List<TelemetryFileEvent> files, List<TelemetryRegistryEvent> registry, List<TelemetryNetworkEvent> network)
    {
        // The durable sequence follows delivery order, which need not be timestamp order.
        long latest = 0;
        foreach (var item in files)
        {
            latest = Math.Max(latest, item.TimestampUtc.UtcTicks);
        }
        foreach (var item in registry)
        {
            latest = Math.Max(latest, item.TimestampUtc.UtcTicks);
        }
        foreach (var item in network)
        {
            latest = Math.Max(latest, item.TimestampUtc.UtcTicks);
        }
        return latest;
    }

    // Both queues have already discarded acknowledged events. Merge without consuming
    // either queue so retries return the same page and evictions remain visible as gaps.
    private List<TelemetryFileEvent> ReadFilePageLocked(ref long watermark)
    {
        var files = new List<TelemetryFileEvent>(Math.Min(_fileEvents.Count + _fileReadEvents.Count, MaxDrainEventsPerCategory));
        using var changes = _fileEvents.GetEnumerator();
        using var reads = _fileReadEvents.GetEnumerator();
        bool hasChange = changes.MoveNext();
        bool hasRead = reads.MoveNext();
        while (hasChange || hasRead)
        {
            bool nextIsRead = hasRead && (!hasChange || reads.Current.Sequence < changes.Current.Sequence);
            TelemetryFileEvent next = nextIsRead ? reads.Current : changes.Current;
            if (next.Sequence > watermark)
            {
                break;
            }

            if (files.Count == MaxDrainEventsPerCategory)
            {
                watermark = files[^1].Sequence;
                break;
            }

            files.Add(next);
            if (nextIsRead)
            {
                hasRead = reads.MoveNext();
            }
            else
            {
                hasChange = changes.MoveNext();
            }
        }

        return files;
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
            _started = false;
        }

        lock (s_deviceMapLock)
        {
            if (s_explicitMountsByCollector.Remove(this))
            {
                _explicitMountMappings.Clear();
                _ = RefreshDeviceMappingsLocked();
            }
        }

        SignalActiveTrackedZero();
        _activeZeroWakeup.Dispose();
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
            _ = _trackedPidSet.TryRemove(processId, out _);
            _ = _explorerPids.Remove(processId);
            _ = _packageByPid.Remove(processId);
            _ = _pendingBreakawayHints.Remove(processId);
            _ = _knownUntrackedMetadata.Remove(processId);
            if (_activeInstanceKeyByPid.Remove(processId, out ulong activeKey))
            {
                _provisionalCreationTimes.Remove(processId);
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

    private bool TryGetEventActorLocked(int pid, DateTimeOffset timestamp, out string? imageName, out ulong startKey)
    {
        imageName = null;
        startKey = 0;
        if (!IsTelemetryEnabled || !_trackedPids.Contains(pid) ||
            !_activeInstanceKeyByPid.TryGetValue(pid, out ulong key) ||
            !_processesByInstanceKey.TryGetValue(key, out TelemetryProcessRecord? actor) ||
            actor.ProcessId != pid || !actor.IsAlive ||
            (_pendingExecExits.TryGetValue(pid, out PendingExecExit pending)
                && (timestamp < pending.Created || timestamp > pending.Exited
                    || Stopwatch.GetElapsedTime(pending.Since) >= s_execDrainLimit)) ||
            (timestamp < actor.StartedAtUtc && (actor.ProcessStartKey != 0 || _provisionalCreationTimes.ContainsKey(pid))))
        {
            // Late events must never acquire the current generation of a reused PID.
            return false;
        }

        imageName = actor.ImageName;
        startKey = actor.ProcessStartKey;
        return true;
    }

    internal void RecordFileEvent(
        string action,
        string rawPath,
        int processId,
        long sizeBytes = 0,
        DateTimeOffset? timestampUtc = null,
        string? oldPath = null,
        bool coalesce = false)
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
        if (!AllowsFileObservation(action, normalizedPath))
        {
            return;
        }

        bool canExtract = (string.Equals(action, "Created", StringComparison.Ordinal)
                || string.Equals(action, "Modified", StringComparison.Ordinal)
                || string.Equals(action, "Renamed", StringComparison.Ordinal))
            && normalizedPath.Length >= 3
            && char.IsAsciiLetter(normalizedPath[0])
            && normalizedPath[1] == ':';

        DateTimeOffset timestamp = timestampUtc ?? DateTimeOffset.UtcNow;

        lock (_stateLock)
        {
            if (!TryGetEventActorLocked(processId, timestamp, out string? processName, out ulong startKey))
            {
                return;
            }

            // An overwrite open and the first write request both use Modified on the wire.
            // Coalescing the open with the write would discard the only measured request.
            if (coalesce && !ShouldEmitFileAction(
                new(processId, startKey, action, normalizedPath, sizeBytes > 0), timestamp.UtcTicks))
            {
                return;
            }

            if (canExtract)
            {
                TryAutoWatchDroppedExecutableLocked(normalizedPath);
                TryRecordScheduledTaskFileTouchLocked(processId, normalizedPath);
            }

            long seq = ++_sequence;
            bool isRead = action == TelemetryFileEvent.ReadRequestAction;
            EnqueueBounded(
                isRead ? _fileReadEvents : _fileEvents,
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
                    OldPath: oldPath,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: startKey),
                isRead ? MaxQueuedFileReads : MaxEventsPerCategory);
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
        DateTimeOffset timestamp = timestampUtc ?? DateTimeOffset.UtcNow;

        lock (_stateLock)
        {
            if (!TryGetEventActorLocked(processId, timestamp, out string? processName, out ulong startKey))
            {
                return;
            }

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
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: startKey));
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
        DateTimeOffset timestamp = timestampUtc ?? DateTimeOffset.UtcNow;

        lock (_stateLock)
        {
            if (!TryGetEventActorLocked(processId, timestamp, out string? processName, out ulong startKey))
            {
                return;
            }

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
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: startKey));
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

    private static int CompareProcessRecordOrder(TelemetryProcessRecord left, TelemetryProcessRecord right)
    {
        int cmp = left.StartedAtUtc.CompareTo(right.StartedAtUtc);
        return cmp != 0 ? cmp : left.ProcessId.CompareTo(right.ProcessId);
    }

    private static void EnqueueBounded<T>(Queue<T> queue, T item, int capacity = MaxEventsPerCategory)
    {
        queue.Enqueue(item);
        while (queue.Count > capacity)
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
