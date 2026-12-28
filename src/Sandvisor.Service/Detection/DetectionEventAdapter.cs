using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service.Detection;

internal sealed record HookCoincidenceSignal(
    string RuleId,
    string GroupKey,
    string Title,
    string Detail,
    TelemetrySignalSeverity Severity,
    int ProcessId,
    ulong ProcessStartKey,
    string? LeadActor,
    string ExecutionTreeGroup,
    DateTimeOffset TimestampUtc,
    IReadOnlyList<string> AttckIds,
    IReadOnlyList<string> MaliciousAxes,
    bool IsStrong);

internal sealed record ProcessTreeResolution(
    string ExecutionTreeGroup,
    bool IsCrossProcess,
    string? LeadActor,
    string? InstanceKey,
    ulong ResolvedStartKey);

/// <summary>
/// Translates guest telemetry batches, authoritative host feeds (VPN/WFP/Audit/MemoryUnmapper),
/// and offline VHDX/Registry hive diffs into validated <see cref="OpenEvent"/> streams for
/// <see cref="AstaRuleBatchEvaluator"/>. Tracks <c>ExecutionTreeGroup</c> (rooted at the first
/// non-shell/non-browser payload process with <c>CreatorProcessId</c> bridging for WMI/SCM/Task
/// breakaways), maintains the 500 ms cross-batch <c>HookCoincidence</c> ring (up to 64 signals/slice),
/// and extracts strictly sanitized whitelisted API arguments (<c>opencl.dll</c>/<c>nvcuda.dll</c>,
/// <c>stratum_jsonrpc</c>, <c>smb_admin_share</c>, <c>FSCTL_DELETE_USN_JOURNAL</c>, <c>lsass_target</c>,
/// <c>callerTrustTier</c>).
/// </summary>
internal sealed class DetectionEventAdapter
{
    public const string HostAuditGroup = "HOST_AUDIT";
    public const int MaxExecutionTreeDepth = 6;
    public const int MaxCoincidenceSignalsPerSlice = 64;

    private const int MaxTrackedProcesses = 4_096;
    private const int ProcessEvictionBatchSize = 512;
    private const int MaxHookCoincidenceRingEntries = 256;
    private const int MaxWfpBlockedWindowEntries = 512;
    private const int WfpBurstEventThreshold = 10;
    private const int WfpBurstDistinctEndpointThreshold = 5;
    private const int WfpLanBreachAttemptThreshold = 5;
    private const long WfpExfilBytesThreshold = 65_536L;
    private const uint EventFlagUnhookSuspicious = 0x0004u;
    private const int MaxFieldChars = 16_384;
    private const int MaxApiPathChars = 512;
    private static readonly TimeSpan s_hookCoincidenceWindow = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan s_secretExfilCoincidenceWindow = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_wfpBurstWindow = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_wfpSignalCooldown = TimeSpan.FromSeconds(60);

    private sealed class TrackedProcessNode
    {
        public required int ProcessId { get; init; }

        public required ulong ProcessStartKey { get; init; }

        public required string ImageName { get; set; }

        public string? ImagePath { get; set; }

        public required DateTimeOffset StartedAtUtc { get; init; }

        public required string ExecutionTreeGroup { get; init; }

        public required int Depth { get; init; }

        public required bool IsShellOrBrowserContainer { get; init; }

        public required string InstanceKey { get; init; }

        public bool IsAlive { get; set; }

        public (int Pid, ulong Key)? ParentKey { get; init; }

        public int ChildCount { get; set; }

        public long InsertionOrder { get; init; }
    }

    private readonly record struct WfpBlockedObservation(
        DateTimeOffset TimestampUtc,
        string Endpoint,
        ushort Port,
        bool IsPrivateIp,
        long BytesSent);

    private readonly record struct HookRingObservation(
        DateTimeOffset TimestampUtc,
        int ProcessId,
        ulong ProcessStartKey,
        string ApiName,
        string Category,
        uint CallerTrustTier,
        HookCoincidenceTrait Traits);

    [Flags]
    private enum HookCoincidenceTrait
    {
        None = 0,
        RemoteMemoryWrite = 1 << 0,
        ThreadOrApcStart = 1 << 1,
        SecretRead = 1 << 2,
        OutboundSend = 1 << 3,
        CryptoEncrypt = 1 << 4,
        MemoryProtectionChange = 1 << 5,
        EvasionOrTamper = 1 << 6,
    }

    private static readonly HashSet<string> s_shellOrBrowserContainers = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "conhost.exe",
        "windowsterminal.exe",
        "openconsole.exe",
        "svchost.exe",
        "services.exe",
        "wininit.exe",
        "winlogon.exe",
        "sihost.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "wmiprvse.exe",
        "dllhost.exe",
        "mmc.exe",
        "taskeng.exe",
        "sysdisp.exe",
        "sandvisor.guestagent.exe",
        "userinit.exe",
        "msedge.exe",
        "chrome.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "iexplore.exe",
    };

    private static readonly string[] s_stratumIndicators =
    [
        "mining.subscribe",
        "mining.authorize",
        "mining.submit",
        "mining.notify",
        "mining.set_difficulty",
        "stratum",
    ];

    private sealed record SessionHealthWatermark(
        ulong EventsLost,
        ulong RealTimeBuffersLost,
        ulong RingDropped,
        ulong HookRingDropped);

    private readonly Dictionary<(int Pid, ulong Key), TrackedProcessNode> _processesByKey = [];
    private readonly Dictionary<int, TrackedProcessNode> _latestByPid = [];
    private readonly HashSet<int> _lsassPids = [];
    private readonly Queue<HookRingObservation> _hookCoincidenceRing = new();
    private readonly HashSet<(int Pid, ulong Key, string RuleId)> _coincidenceDedupe = [];
    private readonly Queue<WfpBlockedObservation> _wfpBlockedWindow = new();
    private readonly Dictionary<string, SessionHealthWatermark> _healthWatermarks = new(StringComparer.OrdinalIgnoreCase);
    private ulong _hookRingDroppedWatermark;
    private readonly List<string> _plan9SharePrefixes =
    [
        @"C:\Shared\",
        @"\\tsclient\",
        @"\\sandvisor-share\",
    ];

    private int _bootSeq;
    private long _nextEventSequence;
    private long _nextSignalSequence;
    private long _nextInsertionOrder;
    private int _coincidenceCountInCurrentSlice;
    private DateTimeOffset? _lastWfpBurstSignalUtc;
    private DateTimeOffset? _lastWfpBreachSignalUtc;
    private bool _guestAgentDiskTamperSignalEmitted;

    public DetectionEventAdapter(int bootSeq = 1)
    {
        _bootSeq = Math.Max(1, bootSeq);
    }

    public int BootSeq => _bootSeq;

    public static string ResolveMappedHostSignalCode(string? signalCode) => MapHostSignalCode(signalCode);

    public void MarkGuestAgentDiskTamperEmitted() => _guestAgentDiskTamperSignalEmitted = true;

    public void ResetForBoot(int bootSeq)
    {
        _bootSeq = Math.Max(1, bootSeq);
        _processesByKey.Clear();
        _latestByPid.Clear();
        _lsassPids.Clear();
        _hookCoincidenceRing.Clear();
        _coincidenceDedupe.Clear();
        _wfpBlockedWindow.Clear();
        _healthWatermarks.Clear();
        _hookRingDroppedWatermark = 0UL;
        _nextEventSequence = 0;
        _nextSignalSequence = 0;
        _nextInsertionOrder = 0;
        _coincidenceCountInCurrentSlice = 0;
        _lastWfpBurstSignalUtc = null;
        _lastWfpBreachSignalUtc = null;
        _guestAgentDiskTamperSignalEmitted = false;
    }

    public void ResetSliceCoincidenceBudget()
    {
        _coincidenceCountInCurrentSlice = 0;
        _coincidenceDedupe.Clear();
    }

    public void SeedProcessFromDb(TelemetryProcessRecord process)
    {
        ArgumentNullException.ThrowIfNull(process);
        _ = TrackProcess(process);
    }

    public EventCategoryMask ComputePreBatchGapMask(GuestTelemetryBatch batch)
    {
        ArgumentNullException.ThrowIfNull(batch);

        EventCategoryMask mask = EventCategoryMask.None;
        TelemetryCategoryDropDelta? drops = batch.CategoryDropDelta;
        if (drops is not null)
        {
            if (drops.FileReadDropped > 0)
            {
                mask |= EventCategoryMask.FileRead;
            }

            if (drops.FileMutationDropped > 0)
            {
                mask |= EventCategoryMask.FileMutation;
            }

            if (drops.RegistryDropped > 0)
            {
                mask |= EventCategoryMask.Registry;
            }

            if (drops.NetworkDropped > 0)
            {
                mask |= EventCategoryMask.Network;
            }

            if (drops.ApiDropped > 0)
            {
                mask |= EventCategoryMask.ApiCall;
            }

            if (drops.SignalDropped > 0)
            {
                mask |= EventCategoryMask.ApiSignal;
            }
        }

        if (batch.HealthMetrics is { Count: > 0 } health)
        {
            for (int i = 0; i < health.Count; i++)
            {
                TelemetryHealthMetric metric = health[i];
                string sessionKey = string.IsNullOrWhiteSpace(metric.SessionName) ? "__default__" : metric.SessionName;
                _healthWatermarks.TryGetValue(sessionKey, out SessionHealthWatermark? prev);

                ulong curEventsLost = metric.EventsLost > 0 ? (ulong)metric.EventsLost : 0UL;
                ulong curBuffersLost = metric.RealTimeBuffersLost > 0 ? (ulong)metric.RealTimeBuffersLost : 0UL;
                ulong curRingDropped = metric.RingDropped > 0 ? (ulong)metric.RingDropped : 0UL;
                ulong curHookDropped = metric.HookRingDropped > 0 ? (ulong)metric.HookRingDropped : 0UL;

                ulong deltaEventsLost = ComputeMonotonicDelta(curEventsLost, prev?.EventsLost ?? 0UL);
                ulong deltaBuffersLost = ComputeMonotonicDelta(curBuffersLost, prev?.RealTimeBuffersLost ?? 0UL);
                ulong deltaRingDropped = ComputeMonotonicDelta(curRingDropped, prev?.RingDropped ?? 0UL);
                // HookRingDropped is guest-wide (may be reported on primary or bulk transition notices):
                // track monotonically with a single guest-wide high-water mark so bulk-shedding notices
                // never double-count or regress watermarks.
                ulong deltaHookDropped = ComputeMonotonicDelta(curHookDropped, _hookRingDroppedWatermark);
                _hookRingDroppedWatermark = Math.Max(_hookRingDroppedWatermark, curHookDropped);

                _healthWatermarks[sessionKey] = new SessionHealthWatermark(
                    Math.Max(prev?.EventsLost ?? 0UL, curEventsLost),
                    Math.Max(prev?.RealTimeBuffersLost ?? 0UL, curBuffersLost),
                    Math.Max(prev?.RingDropped ?? 0UL, curRingDropped),
                    Math.Max(prev?.HookRingDropped ?? 0UL, curHookDropped));

                if (deltaHookDropped > 0UL)
                {
                    mask |= EventCategoryMask.ApiCall | EventCategoryMask.ApiSignal;
                }

                if (deltaEventsLost > 0UL || deltaBuffersLost > 0UL || deltaRingDropped > 0UL)
                {
                    // Classify by known GuestEnvironmentLayout session suffixes rather than brittle "Crit" substring
                    // matching (the 5 randomized primary session prefixes SysDiagTrace/PerfMonSess/EvtKernelLog/
                    // DevTraceSess/DispPerfTrace carry no suffix and host Critical Kernel-Process/Network/DNS/WMI).
                    if (sessionKey.EndsWith("_Bulk", StringComparison.OrdinalIgnoreCase)
                        || sessionKey.Contains("Bulk", StringComparison.OrdinalIgnoreCase))
                    {
                        // _Bulk hosts both Kernel-File (Create/Write/Rename/Delete) and Kernel-Registry, not only FileRead.
                        mask |= EventCategoryMask.FileMutation | EventCategoryMask.Registry | EventCategoryMask.FileRead;
                    }
                    else if (sessionKey.EndsWith("_SysProc", StringComparison.OrdinalIgnoreCase))
                    {
                        mask |= EventCategoryMask.Process;
                    }
                    else if (sessionKey.EndsWith("_Watchdog", StringComparison.OrdinalIgnoreCase)
                        || sessionKey.Contains("Watchdog", StringComparison.OrdinalIgnoreCase))
                    {
                        mask |= EventCategoryMask.Process | EventCategoryMask.Network;
                    }
                    else
                    {
                        // Unsuffixed primary randomized session (or explicit Critical session):
                        // hosts Kernel-Process, Kernel-Network, DNS, WMI, Services, TaskScheduler, AuditApiCalls.
                        mask |= EventCategoryMask.Process | EventCategoryMask.Network;
                    }
                }
            }
        }

        return mask;
    }

    private static ulong ComputeMonotonicDelta(ulong current, ulong previous) =>
        current > previous ? current - previous : 0UL;

    public void AdaptGuestBatch(
        GuestTelemetryBatch batch,
        List<OpenEvent> outputEvents,
        List<HookCoincidenceSignal> outputCoincidences)
    {
        ArgumentNullException.ThrowIfNull(batch);
        ArgumentNullException.ThrowIfNull(outputEvents);
        ArgumentNullException.ThrowIfNull(outputCoincidences);

        DateTimeOffset latestGuestTimestamp = default;
        static void TrackLatestTimestamp(ref DateTimeOffset latest, DateTimeOffset candidate)
        {
            if (candidate != default && candidate > latest)
            {
                latest = candidate;
            }
        }

        // 1. Processes first so execution trees and start keys are populated for all subsequent events.
        if (batch.Processes is { Count: > 0 } processes)
        {
            for (int i = 0; i < processes.Count; i++)
            {
                TelemetryProcessRecord proc = processes[i];
                if (proc.ProcessId <= 0)
                {
                    continue;
                }

                TrackedProcessNode node = TrackProcess(proc);
                TrackLatestTimestamp(ref latestGuestTimestamp, proc.StartedAtUtc);
                if (proc.ExitedAtUtc.HasValue)
                {
                    TrackLatestTimestamp(ref latestGuestTimestamp, proc.ExitedAtUtc.Value);
                }

                OpenEvent? procEvent = BuildProcessStartEvent(proc, node);
                if (procEvent is not null)
                {
                    outputEvents.Add(procEvent);
                }
            }
        }

        // 2-5. Sequenced guest event streams (Files, Registry, Network, ApiEvents):
        // Preserve cross-category causal order by guest Sequence/Timestamp so multi-step rules
        // (e.g. network.observe -> file.create or file.read -> api.call) match even within a single batch.
        IReadOnlyList<TelemetryFileEvent>? files = batch.Files is { Count: > 0 } ? batch.Files : null;
        IReadOnlyList<TelemetryRegistryEvent>? registry = batch.Registry is { Count: > 0 } ? batch.Registry : null;
        IReadOnlyList<TelemetryNetworkEvent>? network = batch.Network is { Count: > 0 } ? batch.Network : null;
        IReadOnlyList<TelemetryApiEvent>? apiEvents = batch.ApiEvents is { Count: > 0 } ? batch.ApiEvents : null;

        int activeStreamCount = (files is not null ? 1 : 0)
            + (registry is not null ? 1 : 0)
            + (network is not null ? 1 : 0)
            + (apiEvents is not null ? 1 : 0);

        if (activeStreamCount == 1)
        {
            if (files is not null)
            {
                for (int i = 0; i < files.Count; i++)
                {
                    TrackLatestTimestamp(ref latestGuestTimestamp, files[i].TimestampUtc);
                    if (BuildGuestFileEvent(files[i]) is { } ev)
                    {
                        outputEvents.Add(ev);
                    }
                }
            }
            else if (registry is not null)
            {
                for (int i = 0; i < registry.Count; i++)
                {
                    TrackLatestTimestamp(ref latestGuestTimestamp, registry[i].TimestampUtc);
                    if (BuildGuestRegistryEvent(registry[i]) is { } ev)
                    {
                        outputEvents.Add(ev);
                    }
                }
            }
            else if (network is not null)
            {
                for (int i = 0; i < network.Count; i++)
                {
                    TrackLatestTimestamp(ref latestGuestTimestamp, network[i].TimestampUtc);
                    if (BuildNetworkEvent(network[i], forceHostVerified: false) is { } ev)
                    {
                        outputEvents.Add(ev);
                    }
                }
            }
            else if (apiEvents is not null)
            {
                for (int i = 0; i < apiEvents.Count; i++)
                {
                    TelemetryApiEvent api = apiEvents[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, api.TimestampUtc);
                    if (BuildApiCallEvent(api, out OpenEvent? syntheticModuleLoad) is { } ev)
                    {
                        outputEvents.Add(ev);
                    }

                    if (syntheticModuleLoad is not null)
                    {
                        outputEvents.Add(syntheticModuleLoad);
                    }

                    EvaluateHookCoincidence(api, outputCoincidences);
                }
            }
        }
        else if (activeStreamCount > 1)
        {
            int totalSequenced = (files?.Count ?? 0)
                + (registry?.Count ?? 0)
                + (network?.Count ?? 0)
                + (apiEvents?.Count ?? 0);
            var ordered = new List<(long Sequence, long TimestampTicks, byte CategoryOrder, int Index)>(totalSequenced);

            if (files is not null)
            {
                for (int i = 0; i < files.Count; i++)
                {
                    TelemetryFileEvent item = files[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                    ordered.Add((item.Sequence, item.TimestampUtc.UtcTicks, 0, i));
                }
            }

            if (registry is not null)
            {
                for (int i = 0; i < registry.Count; i++)
                {
                    TelemetryRegistryEvent item = registry[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                    ordered.Add((item.Sequence, item.TimestampUtc.UtcTicks, 1, i));
                }
            }

            if (network is not null)
            {
                for (int i = 0; i < network.Count; i++)
                {
                    TelemetryNetworkEvent item = network[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                    ordered.Add((item.Sequence, item.TimestampUtc.UtcTicks, 2, i));
                }
            }

            if (apiEvents is not null)
            {
                for (int i = 0; i < apiEvents.Count; i++)
                {
                    TelemetryApiEvent item = apiEvents[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                    ordered.Add((item.Sequence, item.TimestampUtc.UtcTicks, 3, i));
                }
            }

            ordered.Sort(static (a, b) =>
            {
                int cmp = a.Sequence.CompareTo(b.Sequence);
                if (cmp != 0)
                {
                    return cmp;
                }

                cmp = a.TimestampTicks.CompareTo(b.TimestampTicks);
                if (cmp != 0)
                {
                    return cmp;
                }

                cmp = a.CategoryOrder.CompareTo(b.CategoryOrder);
                return cmp != 0 ? cmp : a.Index.CompareTo(b.Index);
            });

            for (int i = 0; i < ordered.Count; i++)
            {
                (_, _, byte cat, int idx) = ordered[i];
                switch (cat)
                {
                    case 0:
                        if (BuildGuestFileEvent(files![idx]) is { } fileEv)
                        {
                            outputEvents.Add(fileEv);
                        }

                        break;

                    case 1:
                        if (BuildGuestRegistryEvent(registry![idx]) is { } regEv)
                        {
                            outputEvents.Add(regEv);
                        }

                        break;

                    case 2:
                        if (BuildNetworkEvent(network![idx], forceHostVerified: false) is { } netEv)
                        {
                            outputEvents.Add(netEv);
                        }

                        break;

                    case 3:
                        TelemetryApiEvent api = apiEvents![idx];
                        if (BuildApiCallEvent(api, out OpenEvent? syntheticModuleLoad) is { } apiEv)
                        {
                            outputEvents.Add(apiEv);
                        }

                        if (syntheticModuleLoad is not null)
                        {
                            outputEvents.Add(syntheticModuleLoad);
                        }

                        EvaluateHookCoincidence(api, outputCoincidences);
                        break;
                }
            }
        }

        // 6. Security signals (Guest UserApiHook AND LiveKernel Tier-A signals).
        if (batch.SecuritySignals is { Count: > 0 } signals)
        {
            for (int i = 0; i < signals.Count; i++)
            {
                TrackLatestTimestamp(ref latestGuestTimestamp, signals[i].TimestampUtc);
                OpenEvent? ev = BuildSecuritySignalEvent(signals[i], forceHostVerified: false);
                if (ev is not null)
                {
                    outputEvents.Add(ev);
                }
            }
        }

        // 7. Periodic process CPU deltas aligned to the guest batch's own clock (resistant to host/guest clock skew).
        if (batch.ProcessCpuDeltas is { Count: > 0 } cpuDeltas)
        {
            DateTimeOffset cpuTimestamp = latestGuestTimestamp != default
                ? latestGuestTimestamp
                : DateTimeOffset.UtcNow;
            for (int i = 0; i < cpuDeltas.Count; i++)
            {
                OpenEvent? ev = BuildProcessCpuEvent(cpuDeltas[i], cpuTimestamp);
                if (ev is not null)
                {
                    outputEvents.Add(ev);
                }
            }
        }
    }

    public void AdaptHostEvents(
        IReadOnlyList<TelemetryNetworkEvent>? hostNetworkEvents,
        IReadOnlyList<TelemetrySecuritySignal>? hostSecuritySignals,
        List<OpenEvent> outputEvents)
    {
        ArgumentNullException.ThrowIfNull(outputEvents);

        bool explicitWfpBurstPresent = false;
        bool explicitWfpBreachPresent = false;
        if (hostSecuritySignals is { Count: > 0 })
        {
            for (int i = 0; i < hostSecuritySignals.Count; i++)
            {
                string mapped = MapHostSignalCode(hostSecuritySignals[i].SignalCode);
                if (string.Equals(mapped, "WfpBlockedBurst", StringComparison.Ordinal))
                {
                    explicitWfpBurstPresent = true;
                }
                else if (string.Equals(mapped, "WfpIsolationBreachAttempt", StringComparison.Ordinal))
                {
                    explicitWfpBreachPresent = true;
                }
            }
        }

        if (hostNetworkEvents is { Count: > 0 })
        {
            for (int i = 0; i < hostNetworkEvents.Count; i++)
            {
                TelemetryNetworkEvent netEvent = hostNetworkEvents[i];
                OpenEvent? ev = BuildNetworkEvent(netEvent, forceHostVerified: true);
                if (ev is not null)
                {
                    outputEvents.Add(ev);
                }

                if (netEvent.IsBlocked)
                {
                    TrackWfpBlockedNetworkEvent(
                        netEvent,
                        explicitWfpBurstPresent,
                        explicitWfpBreachPresent,
                        outputEvents);
                }
            }
        }

        if (hostSecuritySignals is { Count: > 0 })
        {
            for (int i = 0; i < hostSecuritySignals.Count; i++)
            {
                OpenEvent? ev = BuildSecuritySignalEvent(hostSecuritySignals[i], forceHostVerified: true);
                if (ev is not null)
                {
                    outputEvents.Add(ev);
                }
            }
        }
    }

    public void AdaptOfflineDiff(
        OfflineDiffResult diff,
        DateTimeOffset scannedAtUtc,
        List<OpenEvent> outputEvents)
    {
        ArgumentNullException.ThrowIfNull(diff);
        ArgumentNullException.ThrowIfNull(outputEvents);

        if (diff.GuestAgentBinaryTampered && !_guestAgentDiskTamperSignalEmitted)
        {
            _guestAgentDiskTamperSignalEmitted = true;
            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["signal"] = "GuestAgentDiskTampered",
                ["category"] = "Tamper",
                ["severity"] = "Critical",
                ["source"] = "DiskDiff",
            };
            if (!string.IsNullOrWhiteSpace(diff.GuestAgentBinaryTamperDetail))
            {
                fields["summary"] = SanitizeField(diff.GuestAgentBinaryTamperDetail, 512);
            }

            outputEvents.Add(new OpenEvent(
                Event: "host.signal",
                Sequence: 0,
                TimestampUtc: scannedAtUtc,
                ProcessId: 0,
                ProcessStartKey: 0,
                Fields: fields)
            {
                TrustLevel = EventTrustLevel.HostVerified,
            });
        }

        if (diff.GuestAgentServiceTampered)
        {
            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["signal"] = "GuestAgentBinaryModified",
                ["category"] = "Tamper",
                ["severity"] = "Critical",
                ["source"] = "DiskDiff",
            };
            if (!string.IsNullOrWhiteSpace(diff.GuestAgentServiceTamperDetail))
            {
                fields["summary"] = SanitizeField(diff.GuestAgentServiceTamperDetail, 512);
            }

            outputEvents.Add(new OpenEvent(
                Event: "host.signal",
                Sequence: 0,
                TimestampUtc: scannedAtUtc,
                ProcessId: 0,
                ProcessStartKey: 0,
                Fields: fields)
            {
                TrustLevel = EventTrustLevel.HostVerified,
            });
        }

        for (int i = 0; i < diff.Files.Count; i++)
        {
            TelemetryFileEvent file = diff.Files[i];
            if (string.IsNullOrWhiteSpace(file.Path))
            {
                continue;
            }

            string cleanPath = SanitizeField(file.Path, MaxFieldChars);
            if (cleanPath.Length == 0)
            {
                continue;
            }

            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["path"] = cleanPath,
                ["action"] = string.IsNullOrWhiteSpace(file.Action) ? "Modified" : SanitizeField(file.Action, 64),
                ["sizeBytes"] = Math.Max(0L, file.SizeBytes).ToString(CultureInfo.InvariantCulture),
                ["isExtractable"] = file.CanExtract ? "true" : "false",
                ["source"] = "DiskDiff",
            };

            if (!string.IsNullOrWhiteSpace(file.Sha256))
            {
                fields["sha256"] = SanitizeField(file.Sha256, 128);
            }

            if (diff.TryGetFileEntropy(file.Path, out double entropy) && double.IsFinite(entropy))
            {
                fields["entropy"] = entropy.ToString("F2", CultureInfo.InvariantCulture);
            }

            outputEvents.Add(new OpenEvent(
                Event: "disk.file",
                Sequence: 0,
                TimestampUtc: scannedAtUtc,
                ProcessId: 0,
                ProcessStartKey: 0,
                Fields: fields)
            {
                TrustLevel = EventTrustLevel.HostVerified,
            });
        }

        if (diff.RegistryChanges is { Count: > 0 } regChanges)
        {
            for (int i = 0; i < regChanges.Count; i++)
            {
                OfflineRegistryDiffEntry entry = regChanges[i];
                string normalizedKey = NormalizeRegistryKeyPath(entry.KeyPath);
                if (normalizedKey.Length == 0)
                {
                    continue;
                }

                var fields = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["key"] = SanitizeField(normalizedKey, MaxFieldChars),
                    ["action"] = string.IsNullOrWhiteSpace(entry.Action) ? "Modified" : SanitizeField(entry.Action, 64),
                    ["isPersistence"] = entry.IsPersistence ? "true" : "false",
                    ["source"] = "DiskDiff",
                };

                if (!string.IsNullOrWhiteSpace(entry.ValueName))
                {
                    fields["value"] = SanitizeField(entry.ValueName, 512);
                }

                if (!string.IsNullOrWhiteSpace(entry.CurrentValue))
                {
                    fields["data"] = SanitizeField(entry.CurrentValue, 4_096);
                }

                outputEvents.Add(new OpenEvent(
                    Event: "disk.registry",
                    Sequence: 0,
                    TimestampUtc: scannedAtUtc,
                    ProcessId: 0,
                    ProcessStartKey: 0,
                    Fields: fields)
                {
                    TrustLevel = EventTrustLevel.HostVerified,
                });
            }
        }
    }

    public ProcessTreeResolution ResolveTreeGroup(
        int processId,
        ulong processStartKey,
        EventTrustLevel trustLevel,
        IReadOnlyList<ulong>? multiProcessKeys = null)
    {
        if (trustLevel == EventTrustLevel.HostVerified && processId <= 0)
        {
            return new ProcessTreeResolution(
                ExecutionTreeGroup: HostAuditGroup,
                IsCrossProcess: false,
                LeadActor: null,
                InstanceKey: null,
                ResolvedStartKey: 0);
        }

        TrackedProcessNode? node = FindTrackedProcess(processId, processStartKey);
        bool hasMultipleActors = CountDistinctNonZeroKeys(multiProcessKeys) >= 2;

        if (node is not null)
        {
            bool isCrossProcess = hasMultipleActors || (node.Depth is > 0 and <= MaxExecutionTreeDepth);
            return new ProcessTreeResolution(
                ExecutionTreeGroup: node.ExecutionTreeGroup,
                IsCrossProcess: isCrossProcess,
                LeadActor: node.ImageName,
                InstanceKey: node.InstanceKey,
                ResolvedStartKey: node.ProcessStartKey);
        }

        if (processId <= 0)
        {
            return new ProcessTreeResolution(
                ExecutionTreeGroup: HostAuditGroup,
                IsCrossProcess: hasMultipleActors,
                LeadActor: null,
                InstanceKey: null,
                ResolvedStartKey: 0);
        }

        ulong fallbackKey = SanitizeStartKey(processStartKey, processId, 0);
        string fallbackGroup = string.Create(CultureInfo.InvariantCulture, $"tree:{_bootSeq}:pid{processId}");
        return new ProcessTreeResolution(
            ExecutionTreeGroup: fallbackGroup,
            IsCrossProcess: hasMultipleActors,
            LeadActor: null,
            InstanceKey: null,
            ResolvedStartKey: fallbackKey);
    }

    private TrackedProcessNode TrackProcess(TelemetryProcessRecord proc)
    {
        int pid = Math.Max(1, proc.ProcessId);
        DateTimeOffset started = proc.StartedAtUtc == default ? DateTimeOffset.UtcNow : proc.StartedAtUtc.ToUniversalTime();
        ulong startKey = SanitizeStartKey(proc.ProcessStartKey, pid, started.UtcTicks);
        string imageName = ExtractImageName(proc.ImageName, proc.ImagePath, pid);
        bool isAlive = proc.IsAlive && !proc.ExitedAtUtc.HasValue;

        if (string.Equals(imageName, "lsass.exe", StringComparison.OrdinalIgnoreCase))
        {
            _lsassPids.Add(pid);
        }
        else if (!imageName.StartsWith("pid-", StringComparison.OrdinalIgnoreCase))
        {
            _lsassPids.Remove(pid);
        }

        if (_processesByKey.TryGetValue((pid, startKey), out TrackedProcessNode? existing))
        {
            if (!string.IsNullOrWhiteSpace(imageName) && !imageName.StartsWith("pid-", StringComparison.OrdinalIgnoreCase))
            {
                existing.ImageName = imageName;
            }

            if (!string.IsNullOrWhiteSpace(proc.ImagePath))
            {
                existing.ImagePath = proc.ImagePath;
            }

            existing.IsAlive = isAlive;
            _latestByPid[pid] = existing;
            return existing;
        }

        // Bound memory on pathological fork storms by evicting oldest exited/leaf entries instead of clearing all state.
        if (_processesByKey.Count >= MaxTrackedProcesses)
        {
            EvictOldestProcessNodes();
        }

        TrackedProcessNode? parentNode = null;
        if (proc.ParentProcessId > 0)
        {
            parentNode = FindTrackedProcess(proc.ParentProcessId, proc.ParentProcessStartKey);
        }

        // CreatorProcessId bridging for WMI/SCM/Task Scheduler breakaway launches.
        TrackedProcessNode? creatorNode = null;
        if (proc.CreatorProcessId > 0 && proc.CreatorProcessId != proc.ParentProcessId)
        {
            creatorNode = FindTrackedProcess(proc.CreatorProcessId, 0);
        }

        // If a real kernel ProcessStartKey arrives for an already-tracked synthetic pre-ETW snapshot
        // of the same PID, inherit its ExecutionTreeGroup so findings never duplicate across two trees.
        TrackedProcessNode? syntheticPredecessor = null;
        if (proc.ProcessStartKey > 0
            && _latestByPid.TryGetValue(pid, out TrackedProcessNode? priorForPid)
            && IsSyntheticStartKey(priorForPid.ProcessStartKey)
            && (priorForPid.ImageName.StartsWith("pid-", StringComparison.OrdinalIgnoreCase)
                || string.Equals(priorForPid.ImageName, imageName, StringComparison.OrdinalIgnoreCase))
            && Math.Abs((started - priorForPid.StartedAtUtc).TotalSeconds) <= 5.0)
        {
            syntheticPredecessor = priorForPid;
        }

        // Only split into a new ExecutionTreeGroup when the parent is a root-level (depth 0)
        // shell/browser container so payload -> cmd/powershell -> child remains in payload's tree.
        TrackedProcessNode? attachedParent = null;
        string treeGroup;
        int depth;
        if (syntheticPredecessor is not null)
        {
            treeGroup = syntheticPredecessor.ExecutionTreeGroup;
            depth = syntheticPredecessor.Depth;
            if (syntheticPredecessor.ParentKey is { } priorParentKey
                && _processesByKey.TryGetValue(priorParentKey, out TrackedProcessNode? priorParentNode))
            {
                attachedParent = priorParentNode;
            }
        }
        else if (parentNode is not null && !ShouldSplitNewTreeFromParent(parentNode))
        {
            attachedParent = parentNode;
            treeGroup = parentNode.ExecutionTreeGroup;
            depth = Math.Min(MaxExecutionTreeDepth, parentNode.Depth + 1);
        }
        else if (creatorNode is not null && !ShouldSplitNewTreeFromParent(creatorNode))
        {
            attachedParent = creatorNode;
            treeGroup = creatorNode.ExecutionTreeGroup;
            depth = Math.Min(MaxExecutionTreeDepth, creatorNode.Depth + 1);
        }
        else
        {
            treeGroup = string.Create(CultureInfo.InvariantCulture, $"tree:{_bootSeq}:{startKey:x}");
            depth = 0;
        }

        bool isContainer = s_shellOrBrowserContainers.Contains(imageName);
        string instanceKey = proc.ProcessStartKey > 0
            ? string.Create(CultureInfo.InvariantCulture, $"b:{_bootSeq}:k:{proc.ProcessStartKey}")
            : string.Create(CultureInfo.InvariantCulture, $"b:{_bootSeq}:p:{pid}:{started.UtcTicks}");

        (int Pid, ulong Key)? parentKey = attachedParent is not null
            ? (attachedParent.ProcessId, attachedParent.ProcessStartKey)
            : null;
        if (attachedParent is not null)
        {
            attachedParent.ChildCount++;
        }

        var node = new TrackedProcessNode
        {
            ProcessId = pid,
            ProcessStartKey = startKey,
            ImageName = imageName,
            ImagePath = proc.ImagePath,
            StartedAtUtc = started,
            ExecutionTreeGroup = treeGroup,
            Depth = depth,
            IsShellOrBrowserContainer = isContainer,
            InstanceKey = instanceKey,
            IsAlive = isAlive,
            ParentKey = parentKey,
            InsertionOrder = ++_nextInsertionOrder,
        };

        _processesByKey[(pid, startKey)] = node;
        _latestByPid[pid] = node;
        return node;
    }

    private static bool ShouldSplitNewTreeFromParent(TrackedProcessNode parent) =>
        parent.IsShellOrBrowserContainer && parent.Depth == 0;

    private void EvictOldestProcessNodes()
    {
        int toEvict = Math.Min(ProcessEvictionBatchSize, _processesByKey.Count);
        if (toEvict <= 0)
        {
            return;
        }

        var candidates = new List<((int Pid, ulong Key) Id, TrackedProcessNode Node, int Priority)>(_processesByKey.Count);
        foreach (KeyValuePair<(int Pid, ulong Key), TrackedProcessNode> pair in _processesByKey)
        {
            TrackedProcessNode node = pair.Value;
            int priority;
            if (string.Equals(node.ImageName, "lsass.exe", StringComparison.OrdinalIgnoreCase))
            {
                priority = 4;
            }
            else if (!node.IsAlive && node.ChildCount <= 0)
            {
                priority = 0;
            }
            else if (!node.IsAlive)
            {
                priority = 1;
            }
            else if (node.ChildCount <= 0)
            {
                priority = 2;
            }
            else
            {
                priority = 3;
            }

            candidates.Add((pair.Key, node, priority));
        }

        candidates.Sort(static (left, right) =>
        {
            int cmp = left.Priority.CompareTo(right.Priority);
            if (cmp != 0)
            {
                return cmp;
            }

            cmp = left.Node.StartedAtUtc.CompareTo(right.Node.StartedAtUtc);
            return cmp != 0 ? cmp : left.Node.InsertionOrder.CompareTo(right.Node.InsertionOrder);
        });

        for (int i = 0; i < toEvict && i < candidates.Count; i++)
        {
            (int Pid, ulong Key) id = candidates[i].Id;
            TrackedProcessNode node = candidates[i].Node;
            if (_processesByKey.Remove(id))
            {
                if (_latestByPid.TryGetValue(id.Pid, out TrackedProcessNode? latest)
                    && ReferenceEquals(latest, node))
                {
                    _latestByPid.Remove(id.Pid);
                }

                if (node.ParentKey is { } parentKey
                    && _processesByKey.TryGetValue(parentKey, out TrackedProcessNode? parent))
                {
                    parent.ChildCount = Math.Max(0, parent.ChildCount - 1);
                }
            }
        }
    }

    private OpenEvent? BuildProcessStartEvent(TelemetryProcessRecord proc, TrackedProcessNode node)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["process"] = SanitizeField(node.ImageName, 260),
        };

        if (!string.IsNullOrWhiteSpace(proc.ImagePath))
        {
            fields["imagePath"] = SanitizeField(proc.ImagePath, MaxFieldChars);
        }

        if (!string.IsNullOrWhiteSpace(proc.CommandLine))
        {
            fields["commandLine"] = SanitizeField(proc.CommandLine, MaxFieldChars);
        }

        if (!string.IsNullOrWhiteSpace(proc.CreationMethod))
        {
            fields["creationMethod"] = SanitizeField(proc.CreationMethod, 64);
        }

        int parentPid = Math.Max(0, proc.ParentProcessId);
        ulong parentKey = parentPid > 0
            ? ResolveParentStartKey(parentPid, proc.ParentProcessStartKey)
            : 0UL;

        long? exitTicks = null;
        if (proc.ExitedAtUtc.HasValue)
        {
            long candidate = proc.ExitedAtUtc.Value.ToUniversalTime().UtcTicks;
            if (candidate >= node.StartedAtUtc.UtcTicks)
            {
                exitTicks = candidate;
            }
        }

        return new OpenEvent(
            Event: "process.start",
            Sequence: 0,
            TimestampUtc: node.StartedAtUtc,
            ProcessId: node.ProcessId,
            ProcessStartKey: node.ProcessStartKey,
            Fields: fields)
        {
            ParentProcessId = parentPid,
            ParentProcessStartKey = parentKey,
            ProcessExitTicks = exitTicks,
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private OpenEvent? BuildGuestFileEvent(TelemetryFileEvent ev)
    {
        string? eventName = MapFileActionToEventName(ev.Action);
        if (eventName is null || string.IsNullOrWhiteSpace(ev.Path))
        {
            return null;
        }

        string cleanPath = SanitizeField(ev.Path, MaxFieldChars);
        if (cleanPath.Length == 0)
        {
            return null;
        }

        int pid = Math.Max(0, ev.ProcessId);
        ulong startKey = ResolveEventStartKey(pid, ev.ProcessStartKey);
        string? procName = ResolveProcessName(ev.ProcessName, pid, startKey);

        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["path"] = cleanPath,
            ["isPlan9Share"] = IsPlan9SharePath(cleanPath) ? "true" : "false",
        };

        if (!string.IsNullOrWhiteSpace(procName))
        {
            fields["process"] = SanitizeField(procName, 260);
        }

        if (eventName == "file.rename" && !string.IsNullOrWhiteSpace(ev.OldPath))
        {
            string cleanOld = SanitizeField(ev.OldPath, MaxFieldChars);
            if (cleanOld.Length > 0)
            {
                fields["oldPath"] = cleanOld;
            }
        }

        if (eventName == "file.write" || ev.SizeBytes > 0)
        {
            fields["sizeBytes"] = Math.Max(0L, ev.SizeBytes).ToString(CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(ev.Sha256))
        {
            fields["sha256"] = SanitizeField(ev.Sha256, 128);
        }

        return new OpenEvent(
            Event: eventName,
            Sequence: ++_nextEventSequence,
            TimestampUtc: NormalizeTimestamp(ev.TimestampUtc),
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private OpenEvent? BuildGuestRegistryEvent(TelemetryRegistryEvent ev)
    {
        string? eventName = MapRegistryActionToEventName(ev.Action);
        if (eventName is null || string.IsNullOrWhiteSpace(ev.KeyPath))
        {
            return null;
        }

        string normalizedKey = NormalizeRegistryKeyPath(ev.KeyPath);
        if (normalizedKey.Length == 0)
        {
            return null;
        }

        int pid = Math.Max(0, ev.ProcessId);
        ulong startKey = ResolveEventStartKey(pid, ev.ProcessStartKey);
        string? procName = ResolveProcessName(ev.ProcessName, pid, startKey);

        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["key"] = SanitizeField(normalizedKey, MaxFieldChars),
        };

        if (!string.IsNullOrWhiteSpace(procName))
        {
            fields["process"] = SanitizeField(procName, 260);
        }

        if (eventName is "registry.set" or "registry.delete" && !string.IsNullOrWhiteSpace(ev.ValueName))
        {
            fields["value"] = SanitizeField(ev.ValueName, 1_024);
        }

        if (eventName == "registry.set" && !string.IsNullOrWhiteSpace(ev.ValueData))
        {
            fields["data"] = SanitizeField(ev.ValueData, 4_096);
        }

        return new OpenEvent(
            Event: eventName,
            Sequence: ++_nextEventSequence,
            TimestampUtc: NormalizeTimestamp(ev.TimestampUtc),
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private OpenEvent? BuildNetworkEvent(TelemetryNetworkEvent ev, bool forceHostVerified)
    {
        bool isHostVerified = forceHostVerified;
        TelemetrySource effectiveSource = isHostVerified
            ? ev.Source
            : ClampGuestSource(ev.Source);

        string endpoint = SanitizeField(ev.RemoteEndpoint, 512);
        string protocol = string.IsNullOrWhiteSpace(ev.Protocol)
            ? "TCP"
            : SanitizeField(ev.Protocol, 32).ToUpperInvariant();

        int pid = isHostVerified ? 0 : Math.Max(0, ev.ProcessId);
        ulong startKey = isHostVerified ? 0UL : ResolveEventStartKey(pid, ev.ProcessStartKey);
        string? procName = isHostVerified ? null : ResolveProcessName(ev.ProcessName, pid, startKey);

        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["protocol"] = protocol,
            ["endpoint"] = endpoint,
            ["port"] = ev.RemotePort.ToString(CultureInfo.InvariantCulture),
            ["blocked"] = ev.IsBlocked ? "true" : "false",
            ["isPrivateIp"] = IsPrivateRfc1918Ip(endpoint) ? "true" : "false",
            ["source"] = effectiveSource.ToString(),
        };

        if (!string.IsNullOrWhiteSpace(ev.DomainName))
        {
            fields["domain"] = SanitizeField(ev.DomainName, 512);
        }

        if (ev.BytesSent > 0)
        {
            fields["bytesSent"] = ev.BytesSent.ToString(CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(procName))
        {
            fields["process"] = SanitizeField(procName, 260);
        }

        return new OpenEvent(
            Event: "network.observe",
            Sequence: isHostVerified ? 0 : ++_nextEventSequence,
            TimestampUtc: NormalizeTimestamp(ev.TimestampUtc),
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = isHostVerified ? EventTrustLevel.HostVerified : EventTrustLevel.GuestReported,
        };
    }

    private OpenEvent? BuildApiCallEvent(
        TelemetryApiEvent api,
        out OpenEvent? syntheticModuleLoad)
    {
        syntheticModuleLoad = null;

        if (api.ProcessId <= 0)
        {
            return null;
        }

        string apiToken = SanitizeApiIdentifier(api.ApiName);
        if (apiToken.Length == 0)
        {
            return null;
        }

        int pid = api.ProcessId;
        ulong startKey = ResolveEventStartKey(pid, api.ProcessStartKey);
        if (startKey == 0)
        {
            startKey = SanitizeStartKey(0, pid, NormalizeTimestamp(api.TimestampUtc).UtcTicks);
        }

        string trust = MapCallerTrustTier(api.CallerTrustTier);
        string outcome = MapReturnStatusOutcome(apiToken, api.ReturnStatus);

        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["api"] = apiToken,
            ["trust"] = trust,
            ["outcome"] = outcome,
        };

        string categoryToken = SanitizeApiIdentifier(api.Category);
        if (categoryToken.Length > 0)
        {
            fields["category"] = categoryToken;
        }

        ExtractWhitelistedApiArguments(api, apiToken, fields, out string? loadedGpuModule);

        DateTimeOffset timestamp = NormalizeTimestamp(api.TimestampUtc);
        var apiEvent = new OpenEvent(
            Event: "api.call",
            Sequence: ++_nextEventSequence,
            TimestampUtc: timestamp,
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.GuestReported,
        };

        // Emit a companion module.load event for GPU compute libraries so Monitoring rules also match.
        if (!string.IsNullOrEmpty(loadedGpuModule))
        {
            var modFields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["path"] = $@"C:\Windows\System32\{loadedGpuModule}",
            };
            string? procName = ResolveProcessName(api.ProcessName, pid, startKey);
            if (!string.IsNullOrWhiteSpace(procName))
            {
                modFields["process"] = SanitizeField(procName, 260);
            }

            syntheticModuleLoad = new OpenEvent(
                Event: "module.load",
                Sequence: ++_nextEventSequence,
                TimestampUtc: timestamp,
                ProcessId: pid,
                ProcessStartKey: startKey,
                Fields: modFields)
            {
                TrustLevel = EventTrustLevel.GuestReported,
            };
        }

        return apiEvent;
    }

    private OpenEvent? BuildSecuritySignalEvent(TelemetrySecuritySignal signal, bool forceHostVerified)
    {
        bool isHostVerified = forceHostVerified;

        DateTimeOffset timestamp = NormalizeTimestamp(signal.TimestampUtc);

        if (isHostVerified)
        {
            string mappedSignal = MapHostSignalCode(signal.SignalCode);
            if (mappedSignal.Length == 0)
            {
                return null;
            }

            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["signal"] = mappedSignal,
                ["severity"] = signal.Severity.ToString(),
                ["source"] = signal.Source.ToString(),
            };

            if (!string.IsNullOrWhiteSpace(signal.Category))
            {
                fields["category"] = SanitizeField(signal.Category, 64);
            }

            if (!string.IsNullOrWhiteSpace(signal.Summary))
            {
                fields["summary"] = SanitizeField(signal.Summary, 512);
            }

            if (!string.IsNullOrWhiteSpace(signal.Detail))
            {
                fields["reason"] = SanitizeField(signal.Detail, 512);
            }

            if (string.Equals(mappedSignal, "GuestAgentDiskTampered", StringComparison.Ordinal))
            {
                _guestAgentDiskTamperSignalEmitted = true;
            }
            else if (string.Equals(mappedSignal, "WfpBlockedBurst", StringComparison.Ordinal))
            {
                _lastWfpBurstSignalUtc = timestamp;
            }
            else if (string.Equals(mappedSignal, "WfpIsolationBreachAttempt", StringComparison.Ordinal))
            {
                _lastWfpBreachSignalUtc = timestamp;
            }

            return new OpenEvent(
                Event: "host.signal",
                Sequence: 0,
                TimestampUtc: timestamp,
                ProcessId: 0,
                ProcessStartKey: 0,
                Fields: fields)
            {
                TrustLevel = EventTrustLevel.HostVerified,
            };
        }

        // Guest-reported security signals (both UserApiHook AND LiveKernel Tier-A signals).
        int pid = signal.ProcessId;
        if (pid <= 0)
        {
            return null;
        }

        string apiToken = SanitizeApiIdentifier(signal.SignalCode);
        if (apiToken.Length == 0)
        {
            return null;
        }

        ulong startKey = ResolveEventStartKey(pid, signal.ProcessStartKey);
        if (startKey == 0)
        {
            startKey = SanitizeStartKey(0, pid, timestamp.UtcTicks);
        }

        var guestFields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["api"] = apiToken,
        };

        string categoryToken = SanitizeApiIdentifier(signal.Category);
        if (categoryToken.Length > 0)
        {
            guestFields["category"] = categoryToken;
        }

        return new OpenEvent(
            Event: "api.signal",
            Sequence: ++_nextSignalSequence,
            TimestampUtc: timestamp,
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: guestFields)
        {
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private static TelemetrySource ClampGuestSource(TelemetrySource source) =>
        source == TelemetrySource.UserApiHook
            ? TelemetrySource.UserApiHook
            : TelemetrySource.LiveKernel;

    private OpenEvent? BuildProcessCpuEvent(TelemetryProcessCpuDelta delta, DateTimeOffset timestamp)
    {
        if (delta.ProcessId <= 0 || !double.IsFinite(delta.CpuPercent) || delta.CpuPercent < 0.0)
        {
            return null;
        }

        int pid = delta.ProcessId;
        ulong startKey = ResolveEventStartKey(pid, delta.ProcessStartKey);
        if (startKey == 0)
        {
            startKey = SanitizeStartKey(0, pid, timestamp.UtcTicks);
        }

        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["cpuPercent"] = Math.Round(delta.CpuPercent, 1, MidpointRounding.AwayFromZero)
                .ToString("F1", CultureInfo.InvariantCulture),
            ["userMs"] = Math.Max(0L, delta.UserTicksDelta / TimeSpan.TicksPerMillisecond)
                .ToString(CultureInfo.InvariantCulture),
            ["kernelMs"] = Math.Max(0L, delta.KernelTicksDelta / TimeSpan.TicksPerMillisecond)
                .ToString(CultureInfo.InvariantCulture),
            ["sampleMs"] = Math.Max(1, delta.SampleWindowMs).ToString(CultureInfo.InvariantCulture),
        };

        TrackedProcessNode? node = FindTrackedProcess(pid, startKey);
        if (node is not null)
        {
            fields["process"] = SanitizeField(node.ImageName, 260);
            if (!string.IsNullOrWhiteSpace(node.ImagePath))
            {
                fields["imagePath"] = SanitizeField(node.ImagePath, MaxFieldChars);
            }
        }

        return new OpenEvent(
            Event: "process.cpu",
            Sequence: 0,
            TimestampUtc: NormalizeTimestamp(timestamp),
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private void EvaluateHookCoincidence(
        TelemetryApiEvent api,
        List<HookCoincidenceSignal> outputCoincidences)
    {
        if (api.ProcessId <= 0)
        {
            return;
        }

        DateTimeOffset ts = NormalizeTimestamp(api.TimestampUtc);
        PruneExpiredHookRing(ts);

        HookCoincidenceTrait trait = ClassifyApiCoincidenceTrait(api);
        if (trait == HookCoincidenceTrait.None)
        {
            return;
        }

        ulong startKey = ResolveEventStartKey(api.ProcessId, api.ProcessStartKey);
        var current = new HookRingObservation(
            ts,
            api.ProcessId,
            startKey,
            api.ApiName,
            api.Category,
            api.CallerTrustTier,
            trait);

        if (_coincidenceCountInCurrentSlice < MaxCoincidenceSignalsPerSlice)
        {
            HookCoincidenceTrait fastPeerTraits = HookCoincidenceTrait.None;
            HookCoincidenceTrait exfilPeerTraits = HookCoincidenceTrait.None;
            foreach (HookRingObservation prior in _hookCoincidenceRing)
            {
                if (prior.ProcessId == current.ProcessId
                    && (prior.ProcessStartKey == 0 || current.ProcessStartKey == 0 || prior.ProcessStartKey == current.ProcessStartKey))
                {
                    TimeSpan delta = ts - prior.TimestampUtc;
                    if (delta <= s_hookCoincidenceWindow)
                    {
                        fastPeerTraits |= prior.Traits;
                    }

                    if (delta <= s_secretExfilCoincidenceWindow)
                    {
                        exfilPeerTraits |= prior.Traits;
                    }
                }
            }

            HookCoincidenceTrait combinedFast = fastPeerTraits | trait;
            HookCoincidenceTrait combinedExfil = exfilPeerTraits | trait;

            if ((combinedFast & (HookCoincidenceTrait.RemoteMemoryWrite | HookCoincidenceTrait.ThreadOrApcStart))
                == (HookCoincidenceTrait.RemoteMemoryWrite | HookCoincidenceTrait.ThreadOrApcStart)
                && (trait & (HookCoincidenceTrait.RemoteMemoryWrite | HookCoincidenceTrait.ThreadOrApcStart)) != 0)
            {
                EmitCoincidenceIfNew(
                    "HookCoincidence.RemoteInjectionPair",
                    "HookCoincidence.Injection",
                    "Cross-batch remote memory write paired with remote execution primitive",
                    "Process wrote remote memory and triggered remote thread/APC execution within 500 ms.",
                    TelemetrySignalSeverity.High,
                    current,
                    ["T1055"],
                    ["loader"],
                    isStrong: true,
                    outputCoincidences);
            }

            if ((combinedExfil & (HookCoincidenceTrait.SecretRead | HookCoincidenceTrait.OutboundSend))
                == (HookCoincidenceTrait.SecretRead | HookCoincidenceTrait.OutboundSend)
                && (trait & (HookCoincidenceTrait.SecretRead | HookCoincidenceTrait.OutboundSend)) != 0)
            {
                EmitCoincidenceIfNew(
                    "HookCoincidence.SecretReadAndSend",
                    "HookCoincidence.Exfiltration",
                    "Cross-batch protected secret read paired with outbound transmission",
                    "Process decrypted protected secrets and transmitted network data within 5 s.",
                    TelemetrySignalSeverity.High,
                    current,
                    ["T1555", "T1041"],
                    ["stealer"],
                    isStrong: true,
                    outputCoincidences);
            }

            if ((combinedFast & (HookCoincidenceTrait.EvasionOrTamper | HookCoincidenceTrait.MemoryProtectionChange))
                == (HookCoincidenceTrait.EvasionOrTamper | HookCoincidenceTrait.MemoryProtectionChange)
                && (trait & (HookCoincidenceTrait.EvasionOrTamper | HookCoincidenceTrait.MemoryProtectionChange)) != 0)
            {
                EmitCoincidenceIfNew(
                    "HookCoincidence.EvasionMemoryPatch",
                    "HookCoincidence.Evasion",
                    "Cross-batch tracing/AMSI evasion paired with memory protection change",
                    "Process modified code memory protection alongside tracing/AMSI routines within 500 ms.",
                    TelemetrySignalSeverity.High,
                    current,
                    ["T1562.001"],
                    ["loader"],
                    isStrong: true,
                    outputCoincidences);
            }
        }

        if (_hookCoincidenceRing.Count >= MaxHookCoincidenceRingEntries)
        {
            _ = _hookCoincidenceRing.Dequeue();
        }

        _hookCoincidenceRing.Enqueue(current);
    }

    private void EmitCoincidenceIfNew(
        string ruleId,
        string groupKey,
        string title,
        string detail,
        TelemetrySignalSeverity severity,
        HookRingObservation obs,
        IReadOnlyList<string> attckIds,
        IReadOnlyList<string> maliciousAxes,
        bool isStrong,
        List<HookCoincidenceSignal> output)
    {
        if (_coincidenceCountInCurrentSlice >= MaxCoincidenceSignalsPerSlice)
        {
            return;
        }

        if (!_coincidenceDedupe.Add((obs.ProcessId, obs.ProcessStartKey, ruleId)))
        {
            return;
        }

        ProcessTreeResolution tree = ResolveTreeGroup(obs.ProcessId, obs.ProcessStartKey, EventTrustLevel.GuestReported);
        _coincidenceCountInCurrentSlice++;
        output.Add(new HookCoincidenceSignal(
            RuleId: ruleId,
            GroupKey: groupKey,
            Title: title,
            Detail: detail,
            Severity: severity,
            ProcessId: obs.ProcessId,
            ProcessStartKey: obs.ProcessStartKey,
            LeadActor: tree.LeadActor,
            ExecutionTreeGroup: tree.ExecutionTreeGroup,
            TimestampUtc: obs.TimestampUtc,
            AttckIds: attckIds,
            MaliciousAxes: maliciousAxes,
            IsStrong: isStrong));
    }

    private void PruneExpiredHookRing(DateTimeOffset now)
    {
        while (_hookCoincidenceRing.Count > 0)
        {
            HookRingObservation oldest = _hookCoincidenceRing.Peek();
            if ((now - oldest.TimestampUtc) > s_secretExfilCoincidenceWindow)
            {
                _ = _hookCoincidenceRing.Dequeue();
            }
            else
            {
                break;
            }
        }
    }

    private static bool IsSelfTargetedApiCall(TelemetryApiEvent api)
    {
        string summary = api.ArgumentsSummary ?? string.Empty;
        string detail = api.Detail ?? string.Empty;
        if (summary.Contains("0xFFFFFFFFFFFFFFFF", StringComparison.OrdinalIgnoreCase)
            || summary.Contains("0xFFFFFFFFFFFFFFFE", StringComparison.OrdinalIgnoreCase)
            || detail.Contains("0xFFFFFFFFFFFFFFFF", StringComparison.OrdinalIgnoreCase)
            || detail.Contains("0xFFFFFFFFFFFFFFFE", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if ((TryExtractTargetPid(summary, out int targetPid) || TryExtractTargetPid(detail, out targetPid))
            && targetPid > 0
            && targetPid == api.ProcessId)
        {
            return true;
        }

        return false;
    }

    private static HookCoincidenceTrait ClassifyApiCoincidenceTrait(TelemetryApiEvent api)
    {
        string? apiName = api.ApiName;
        if (string.IsNullOrWhiteSpace(apiName))
        {
            return HookCoincidenceTrait.None;
        }

        return apiName switch
        {
            "NtWriteVirtualMemory" or "WriteProcessMemory" or "NtMapViewOfSection" =>
                IsSelfTargetedApiCall(api) ? HookCoincidenceTrait.None : HookCoincidenceTrait.RemoteMemoryWrite,
            // Exclude bare NtResumeThread because Windows CreateProcessInternalW routinely invokes
            // NtWriteVirtualMemory + NtResumeThread on every normal child process creation.
            "CreateRemoteThread" or "CreateRemoteThreadEx" or "NtCreateThreadEx"
                or "NtQueueApcThread" or "NtSetContextThread" or "RtlWow64SetThreadContext" =>
                IsSelfTargetedApiCall(api) ? HookCoincidenceTrait.None : HookCoincidenceTrait.ThreadOrApcStart,
            "CryptUnprotectData" or "NCryptDecrypt" or "NCryptUnprotectSecret"
                or "CredReadW" or "CredReadDomainCredentialsW" or "VaultGetItem" or "PK11_Decrypt" =>
                HookCoincidenceTrait.SecretRead,
            "WSASend" or "send" or "WinHttpSendRequest" or "WinHttpWriteData"
                or "HttpSendRequestW" or "SSL_write" =>
                HookCoincidenceTrait.OutboundSend,
            "BCryptEncrypt" or "CryptEncrypt" or "EVP_EncryptUpdate" =>
                HookCoincidenceTrait.CryptoEncrypt,
            "NtProtectVirtualMemory" =>
                HookCoincidenceTrait.MemoryProtectionChange,
            "EtwEventWrite" or "AmsiScanBuffer" or "ControlTraceW" or "StopTraceW" =>
                HookCoincidenceTrait.EvasionOrTamper,
            _ => HookCoincidenceTrait.None,
        };
    }

    private void TrackWfpBlockedNetworkEvent(
        TelemetryNetworkEvent ev,
        bool explicitWfpBurstPresent,
        bool explicitWfpBreachPresent,
        List<OpenEvent> outputEvents)
    {
        DateTimeOffset ts = NormalizeTimestamp(ev.TimestampUtc);
        string endpoint = SanitizeField(ev.RemoteEndpoint, 512);
        bool isPrivateIp = IsPrivateRfc1918Ip(endpoint);
        bool isLinkLocalMetadata = string.Equals(endpoint, "169.254.169.254", StringComparison.Ordinal);

        while (_wfpBlockedWindow.Count > 0)
        {
            WfpBlockedObservation oldest = _wfpBlockedWindow.Peek();
            if ((ts - oldest.TimestampUtc) > s_wfpBurstWindow || oldest.TimestampUtc > ts)
            {
                _ = _wfpBlockedWindow.Dequeue();
            }
            else
            {
                break;
            }
        }

        if (_wfpBlockedWindow.Count >= MaxWfpBlockedWindowEntries)
        {
            _ = _wfpBlockedWindow.Dequeue();
        }

        _wfpBlockedWindow.Enqueue(new WfpBlockedObservation(
            ts,
            endpoint,
            ev.RemotePort,
            isPrivateIp,
            Math.Max(0L, ev.BytesSent)));

        int privateIpBlockedCount = 0;
        var distinctEndpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (WfpBlockedObservation obs in _wfpBlockedWindow)
        {
            if (obs.IsPrivateIp)
            {
                privateIpBlockedCount++;
            }

            if (obs.Endpoint.Length > 0)
            {
                distinctEndpoints.Add(obs.Endpoint);
            }
        }

        bool isBreachAttempt = ev.BytesSent >= WfpExfilBytesThreshold
            || isLinkLocalMetadata
            || privateIpBlockedCount >= WfpLanBreachAttemptThreshold;
        if (isBreachAttempt
            && !explicitWfpBreachPresent
            && (!_lastWfpBreachSignalUtc.HasValue || (ts - _lastWfpBreachSignalUtc.Value) >= s_wfpSignalCooldown))
        {
            _lastWfpBreachSignalUtc = ts;
            outputEvents.Add(BuildSyntheticWfpHostSignal(
                signalCode: "WfpIsolationBreachAttempt",
                severity: "Critical",
                summary: "Host WFP intercepted a blocked isolation breach or covert exfiltration attempt",
                endpoint: endpoint,
                port: ev.RemotePort,
                timestampUtc: ts));
        }

        bool isBlockedBurst = _wfpBlockedWindow.Count >= WfpBurstEventThreshold
            || distinctEndpoints.Count >= WfpBurstDistinctEndpointThreshold;
        if (isBlockedBurst
            && !explicitWfpBurstPresent
            && (!_lastWfpBurstSignalUtc.HasValue || (ts - _lastWfpBurstSignalUtc.Value) >= s_wfpSignalCooldown))
        {
            _lastWfpBurstSignalUtc = ts;
            outputEvents.Add(BuildSyntheticWfpHostSignal(
                signalCode: "WfpBlockedBurst",
                severity: "High",
                summary: "Host WFP intercepted a burst of blocked outbound connections",
                endpoint: endpoint,
                port: ev.RemotePort,
                timestampUtc: ts));
        }
    }

    private static OpenEvent BuildSyntheticWfpHostSignal(
        string signalCode,
        string severity,
        string summary,
        string endpoint,
        ushort port,
        DateTimeOffset timestampUtc)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["signal"] = signalCode,
            ["category"] = "Network",
            ["severity"] = severity,
            ["source"] = nameof(TelemetrySource.HostNetwork),
            ["blocked"] = "true",
            ["summary"] = summary,
        };

        if (!string.IsNullOrEmpty(endpoint))
        {
            fields["endpoint"] = endpoint;
        }

        if (port > 0)
        {
            fields["port"] = port.ToString(CultureInfo.InvariantCulture);
        }

        return new OpenEvent(
            Event: "host.signal",
            Sequence: 0,
            TimestampUtc: timestampUtc,
            ProcessId: 0,
            ProcessStartKey: 0,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.HostVerified,
        };
    }

    private void ExtractWhitelistedApiArguments(
        TelemetryApiEvent api,
        string apiToken,
        Dictionary<string, string> fields,
        out string? loadedGpuModule)
    {
        loadedGpuModule = null;
        string summary = api.ArgumentsSummary ?? string.Empty;
        string detail = api.Detail ?? string.Empty;

        // 1. Module loads: expose ONLY safe whitelisted DLL leaf names from arguments (never api.ModuleName,
        //    which is the hook's declaring module such as ntdll.dll/kernelbase.dll).
        if (apiToken is "LdrLoadDll" or "LoadLibraryExW" or "LoadLibraryW" or "LoadLibraryA")
        {
            string? modLeaf = ExtractLoadedModuleLeafName(summary) ?? ExtractLoadedModuleLeafName(detail);
            if (!string.IsNullOrEmpty(modLeaf))
            {
                string safeMod = SanitizeApiIdentifier(modLeaf);
                if (safeMod.Length > 0)
                {
                    fields["module"] = safeMod;
                    if (string.Equals(safeMod, "opencl.dll", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(safeMod, "nvcuda.dll", StringComparison.OrdinalIgnoreCase))
                    {
                        loadedGpuModule = safeMod.ToLowerInvariant();
                    }
                }
            }
        }

        // 2. Socket send: Stratum JSON-RPC boolean feature tag (never forwards raw payload strings!).
        if (apiToken is "send" or "WSASend")
        {
            if (ContainsStratumSignature(summary) || ContainsStratumSignature(detail))
            {
                fields["tag"] = "stratum_jsonrpc";
            }
        }

        // 3. SMB admin share mounts / copies (prefer SMB admin shares over local \\?\ device paths).
        if (apiToken is "WNetAddConnection2W" or "CopyFileExW" or "CopyFile2")
        {
            string? uncPath = SelectBestUncSharePath(ExtractUncSharePath(summary), ExtractUncSharePath(detail));
            if (!string.IsNullOrEmpty(uncPath))
            {
                fields["path"] = SanitizeField(uncPath, MaxApiPathChars);
                if (IsSmbAdminSharePath(uncPath))
                {
                    fields["tag"] = "smb_admin_share";
                }
            }
        }

        // 4. NtFsControlFile USN journal deletion.
        if (apiToken == "NtFsControlFile")
        {
            if (summary.Contains("FSCTL_DELETE_USN_JOURNAL", StringComparison.OrdinalIgnoreCase)
                || detail.Contains("FSCTL_DELETE_USN_JOURNAL", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x000900f8", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x900f8", StringComparison.OrdinalIgnoreCase))
            {
                fields["ioctl"] = "FSCTL_DELETE_USN_JOURNAL";
                fields["tag"] = "delete_usn_journal";
            }
        }

        // 5. LSASS target tag for credential dump primitives (text OR tracked lsass.exe targetPid).
        if (apiToken is "NtOpenProcess" or "NtReadVirtualMemory" or "MiniDumpWriteDump")
        {
            bool isLsassTarget = summary.Contains("lsass", StringComparison.OrdinalIgnoreCase)
                || detail.Contains("lsass", StringComparison.OrdinalIgnoreCase)
                || (TryExtractTargetPid(summary, out int summaryTargetPid) && _lsassPids.Contains(summaryTargetPid))
                || (TryExtractTargetPid(detail, out int detailTargetPid) && _lsassPids.Contains(detailTargetPid));
            if (isLsassTarget)
            {
                fields["tag"] = "lsass_target";
            }
        }

        // 6. AMSI patch / unhook-suspicious memory protection change on NtProtectVirtualMemory.
        if (apiToken == "NtProtectVirtualMemory")
        {
            bool referencesAmsi = summary.Contains("amsi.dll", StringComparison.OrdinalIgnoreCase)
                || detail.Contains("amsi.dll", StringComparison.OrdinalIgnoreCase)
                || (api.CallerModule is not null && api.CallerModule.Contains("amsi.dll", StringComparison.OrdinalIgnoreCase));
            bool hasUnhookSuspicious = (api.Flags & EventFlagUnhookSuspicious) != 0u;
            if (referencesAmsi)
            {
                fields["module"] = "amsi.dll";
                fields["tag"] = "amsi_patch";
            }
            else if (hasUnhookSuspicious)
            {
                fields["tag"] = "amsi_patch";
            }
        }

        // 7. Socket connect endpoints & ports for LAN scan detection.
        if (apiToken is "WSAConnect" or "connect" or "WinHttpConnect" or "InternetConnectW")
        {
            if (TryExtractIpEndpointAndPort(summary, out string? ip, out ushort port)
                || TryExtractIpEndpointAndPort(detail, out ip, out port))
            {
                if (!string.IsNullOrEmpty(ip))
                {
                    fields["endpoint"] = SanitizeField(ip, MaxApiPathChars);
                }

                if (port > 0)
                {
                    fields["port"] = port.ToString(CultureInfo.InvariantCulture);
                }
            }
        }

        // 8. Browser credential store file opens via NtCreateFile/NtOpenFile from non-browser processes.
        //    Correlating on the same real-time hook ring eliminates cross-stream ETW Bulk flush ordering races.
        if (apiToken is "NtCreateFile" or "NtOpenFile")
        {
            string? openedPath = ExtractNtCreateFileWindowsPath(summary) ?? ExtractNtCreateFileWindowsPath(detail);
            if (!string.IsNullOrEmpty(openedPath) && IsBrowserCredentialStorePath(openedPath))
            {
                string? procName = ResolveProcessName(api.ProcessName, api.ProcessId, api.ProcessStartKey);
                if (!IsBrowserExecutableForCredentialPath(procName, openedPath))
                {
                    fields["path"] = SanitizeField(openedPath, MaxApiPathChars);
                    fields["tag"] = "browser_cred_open";
                }
            }
        }
    }

    private static string? ExtractNtCreateFileWindowsPath(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        int marker = text.IndexOf("path=", StringComparison.OrdinalIgnoreCase);
        if (marker < 0)
        {
            return null;
        }

        int start = marker + 5;
        if (start >= text.Length)
        {
            return null;
        }

        int end = text.IndexOf(", ", start, StringComparison.Ordinal);
        string raw = (end > start ? text[start..end] : text[start..]).Trim();
        if (raw.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            raw = raw[4..];
        }
        else if (raw.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            raw = raw[4..];
        }

        return raw.Length >= 3 && char.IsAsciiLetter(raw[0]) && raw[1] == ':' && raw[2] == '\\'
            ? raw
            : null;
    }

    private static bool IsBrowserCredentialStorePath(string path)
    {
        bool isBrowserDir = path.Contains(@"\Google\Chrome\User Data\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Microsoft\Edge\User Data\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\BraveSoftware\Brave-Browser\User Data\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Opera Software\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Mozilla\Firefox\Profiles\", StringComparison.OrdinalIgnoreCase);
        if (!isBrowserDir)
        {
            return false;
        }

        string leaf = Path.GetFileName(path);
        return leaf.Equals("Login Data", StringComparison.OrdinalIgnoreCase)
            || leaf.Equals("Local State", StringComparison.OrdinalIgnoreCase)
            || leaf.Equals("Cookies", StringComparison.OrdinalIgnoreCase)
            || leaf.Equals("logins.json", StringComparison.OrdinalIgnoreCase)
            || leaf.Equals("key4.db", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsBrowserExecutableForCredentialPath(string? processName, string path)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return false;
        }

        string leaf = Path.GetFileName(processName.Trim());
        if (path.Contains(@"\Google\Chrome\", StringComparison.OrdinalIgnoreCase))
        {
            return leaf.Equals("chrome.exe", StringComparison.OrdinalIgnoreCase);
        }

        if (path.Contains(@"\Microsoft\Edge\", StringComparison.OrdinalIgnoreCase))
        {
            return leaf.Equals("msedge.exe", StringComparison.OrdinalIgnoreCase);
        }

        if (path.Contains(@"\BraveSoftware\", StringComparison.OrdinalIgnoreCase))
        {
            return leaf.Equals("brave.exe", StringComparison.OrdinalIgnoreCase);
        }

        if (path.Contains(@"\Opera Software\", StringComparison.OrdinalIgnoreCase))
        {
            return leaf.Equals("opera.exe", StringComparison.OrdinalIgnoreCase);
        }

        if (path.Contains(@"\Mozilla\Firefox\", StringComparison.OrdinalIgnoreCase))
        {
            return leaf.Equals("firefox.exe", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static string MapHostSignalCode(string? signalCode)
    {
        if (string.IsNullOrWhiteSpace(signalCode))
        {
            return string.Empty;
        }

        string trimmed = signalCode.Trim();
        return trimmed switch
        {
            "TelemetryMismatchTampering" => "HostNetworkMismatch",
            "GuestAgentBinaryTamperedOnDisk" => "GuestAgentDiskTampered",
            "GuestAgentAuthTamper" => "GuestAgentBinaryModified",
            _ => SanitizeField(trimmed, 96),
        };
    }

    private static string MapCallerTrustTier(uint callerTrustTier) =>
        callerTrustTier switch
        {
            0u => "system",
            1u => "app",
            >= 2u => "other",
        };

    private static string MapReturnStatusOutcome(string apiName, string? returnStatus)
    {
        if (string.IsNullOrWhiteSpace(returnStatus))
        {
            return "unknown";
        }

        string trimmed = returnStatus.Trim();
        if (apiName.StartsWith("Nt", StringComparison.Ordinal)
            || apiName.StartsWith("Zw", StringComparison.Ordinal)
            || apiName.StartsWith("Ldr", StringComparison.Ordinal)
            || apiName.StartsWith("BCrypt", StringComparison.Ordinal)
            || apiName.StartsWith("NCrypt", StringComparison.Ordinal))
        {
            if (trimmed is "0" or "0x0" or "0x00000000")
            {
                return "success";
            }

            if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                && uint.TryParse(trimmed.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint code))
            {
                return code >= 0x8000_0000u ? "failure" : "success";
            }
        }

        return "unknown";
    }

    private static string? MapFileActionToEventName(string? action)
    {
        if (string.IsNullOrWhiteSpace(action))
        {
            return null;
        }

        return action.Trim().ToLowerInvariant() switch
        {
            "created" or "create" => "file.create",
            "modified" or "write" or "written" or "memorycapture" => "file.write",
            "deleted" or "delete" => "file.delete",
            "renamed" or "rename" => "file.rename",
            "read" => "file.read",
            _ => null,
        };
    }

    private static string? MapRegistryActionToEventName(string? action)
    {
        if (string.IsNullOrWhiteSpace(action))
        {
            return null;
        }

        return action.Trim().ToLowerInvariant() switch
        {
            "setvalue" or "set" or "modified" or "added" => "registry.set",
            "deletevalue" or "deleted" or "delete" => "registry.delete",
            "createkey" => "registry.createKey",
            "deletekey" => "registry.deleteKey",
            _ => null,
        };
    }

    private static string NormalizeRegistryKeyPath(string? rawKey)
    {
        if (string.IsNullOrWhiteSpace(rawKey))
        {
            return string.Empty;
        }

        string key = rawKey.Trim().Replace('/', '\\');
        if (key.StartsWith(@"HKEY_LOCAL_MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            return @"HKLM\" + key[@"HKEY_LOCAL_MACHINE\".Length..];
        }

        if (key.StartsWith(@"HKEY_CURRENT_USER\", StringComparison.OrdinalIgnoreCase))
        {
            return @"HKCU\" + key[@"HKEY_CURRENT_USER\".Length..];
        }

        if (key.StartsWith(@"HKEY_USERS\", StringComparison.OrdinalIgnoreCase))
        {
            return @"HKU\" + key[@"HKEY_USERS\".Length..];
        }

        if (key.StartsWith(@"HKEY_CLASSES_ROOT\", StringComparison.OrdinalIgnoreCase))
        {
            return @"HKCR\" + key[@"HKEY_CLASSES_ROOT\".Length..];
        }

        if (key.StartsWith(@"\REGISTRY\MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            return @"HKLM\" + key[@"\REGISTRY\MACHINE\".Length..];
        }

        if (key.StartsWith(@"\REGISTRY\USER\", StringComparison.OrdinalIgnoreCase))
        {
            return @"HKU\" + key[@"\REGISTRY\USER\".Length..];
        }

        return key;
    }

    private bool IsPlan9SharePath(string path)
    {
        for (int i = 0; i < _plan9SharePrefixes.Count; i++)
        {
            if (path.StartsWith(_plan9SharePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private TrackedProcessNode? FindTrackedProcess(int pid, ulong startKey)
    {
        if (pid <= 0)
        {
            return null;
        }

        if (startKey is > 0 and <= long.MaxValue
            && _processesByKey.TryGetValue((pid, startKey), out TrackedProcessNode? exact))
        {
            return exact;
        }

        return _latestByPid.GetValueOrDefault(pid);
    }

    private ulong ResolveEventStartKey(int pid, ulong rawStartKey)
    {
        if (rawStartKey is > 0 and <= long.MaxValue)
        {
            return rawStartKey;
        }

        if (pid > 0 && _latestByPid.TryGetValue(pid, out TrackedProcessNode? node))
        {
            return node.ProcessStartKey;
        }

        return 0UL;
    }

    private ulong ResolveParentStartKey(int parentPid, ulong rawParentKey)
    {
        if (rawParentKey is > 0 and <= long.MaxValue)
        {
            return rawParentKey;
        }

        if (_latestByPid.TryGetValue(parentPid, out TrackedProcessNode? parent))
        {
            return parent.ProcessStartKey;
        }

        return 0UL;
    }

    private string? ResolveProcessName(string? explicitName, int pid, ulong startKey)
    {
        if (!string.IsNullOrWhiteSpace(explicitName))
        {
            return explicitName.Trim();
        }

        TrackedProcessNode? node = FindTrackedProcess(pid, startKey);
        return node?.ImageName;
    }

    private static bool IsSyntheticStartKey(ulong key) =>
        (key & 0xF000_0000_0000_0000UL) == 0x2000_0000_0000_0000UL;

    private static ulong SanitizeStartKey(ulong rawKey, int pid, long ticks)
    {
        if (rawKey is > 0 and <= long.MaxValue)
        {
            return rawKey;
        }

        ulong synthetic = (0x2000_0000_0000_0000UL
            | ((ulong)(uint)Math.Max(1, pid) << 24)
            | ((ulong)ticks & 0xFF_FFFFUL))
            & 0x7FFF_FFFF_FFFF_FFFFUL;
        return synthetic == 0 ? 1UL : synthetic;
    }

    private static string ExtractImageName(string? imageName, string? imagePath, int pid)
    {
        if (!string.IsNullOrWhiteSpace(imageName))
        {
            return Path.GetFileName(imageName.Trim());
        }

        if (!string.IsNullOrWhiteSpace(imagePath))
        {
            string leaf = Path.GetFileName(imagePath.Trim());
            if (!string.IsNullOrWhiteSpace(leaf))
            {
                return leaf;
            }
        }

        return string.Create(CultureInfo.InvariantCulture, $"pid-{pid}");
    }

    private static int CountDistinctNonZeroKeys(IReadOnlyList<ulong>? keys)
    {
        if (keys is null or { Count: < 2 })
        {
            return keys is { Count: 1 } && keys[0] != 0 ? 1 : 0;
        }

        ulong first = 0;
        int count = 0;
        for (int i = 0; i < keys.Count; i++)
        {
            ulong key = keys[i];
            if (key == 0)
            {
                continue;
            }

            if (count == 0)
            {
                first = key;
                count = 1;
            }
            else if (key != first)
            {
                return 2;
            }
        }

        return count;
    }

    private static bool ContainsStratumSignature(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        for (int i = 0; i < s_stratumIndicators.Length; i++)
        {
            if (text.Contains(s_stratumIndicators[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return text.Contains("jsonrpc", StringComparison.OrdinalIgnoreCase)
            && (text.Contains("\"login\"", StringComparison.OrdinalIgnoreCase)
                || text.Contains("\"job\"", StringComparison.OrdinalIgnoreCase));
    }

    private static string? ExtractLoadedModuleLeafName(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string? dllLeaf = ExtractDllLeafName(text);
        if (!string.IsNullOrEmpty(dllLeaf))
        {
            return dllLeaf;
        }

        if (ContainsDelimitedModuleStem(text, "opencl"))
        {
            return "opencl.dll";
        }

        if (ContainsDelimitedModuleStem(text, "nvcuda"))
        {
            return "nvcuda.dll";
        }

        return null;
    }

    private static bool ContainsDelimitedModuleStem(string text, string stem)
    {
        int searchFrom = 0;
        while (searchFrom <= text.Length - stem.Length)
        {
            int idx = text.IndexOf(stem, searchFrom, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return false;
            }

            bool leftBoundary = idx == 0 || !IsModuleIdentifierChar(text[idx - 1]);
            int afterIdx = idx + stem.Length;
            bool rightBoundary = afterIdx >= text.Length || !IsModuleIdentifierChar(text[afterIdx]);
            if (leftBoundary && rightBoundary)
            {
                return true;
            }

            searchFrom = idx + 1;
        }

        return false;
    }

    private static bool IsModuleIdentifierChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '_' or '-';

    private static string? ExtractDllLeafName(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        int dllIdx = text.IndexOf(".dll", StringComparison.OrdinalIgnoreCase);
        if (dllIdx < 0)
        {
            return null;
        }

        int end = dllIdx + 4;
        int start = dllIdx;
        while (start > 0)
        {
            char c = text[start - 1];
            if (char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.')
            {
                start--;
            }
            else
            {
                break;
            }
        }

        return end > start ? text[start..end] : null;
    }

    private static bool TryExtractTargetPid(string text, out int pid)
    {
        pid = 0;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        ReadOnlySpan<char> span = text.AsSpan();
        int searchFrom = 0;
        while (searchFrom < span.Length)
        {
            int rel = span[searchFrom..].IndexOf("targetPid=", StringComparison.OrdinalIgnoreCase);
            if (rel < 0)
            {
                return false;
            }

            int idx = searchFrom + rel;
            bool leftBoundary = idx == 0 || !char.IsAsciiLetterOrDigit(span[idx - 1]);
            int valueStart = idx + 10;
            if (leftBoundary && valueStart < span.Length)
            {
                if (valueStart + 2 < span.Length
                    && span[valueStart] == '0'
                    && span[valueStart + 1] is 'x' or 'X')
                {
                    int hexStart = valueStart + 2;
                    int hexEnd = hexStart;
                    while (hexEnd < span.Length && Uri.IsHexDigit(span[hexEnd]))
                    {
                        hexEnd++;
                    }

                    if (hexEnd > hexStart
                        && int.TryParse(span[hexStart..hexEnd], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int hexPid)
                        && hexPid > 0)
                    {
                        pid = hexPid;
                        return true;
                    }
                }
                else
                {
                    int decEnd = valueStart;
                    while (decEnd < span.Length && char.IsAsciiDigit(span[decEnd]))
                    {
                        decEnd++;
                    }

                    if (decEnd > valueStart
                        && int.TryParse(span[valueStart..decEnd], NumberStyles.Integer, CultureInfo.InvariantCulture, out int decPid)
                        && decPid > 0)
                    {
                        pid = decPid;
                        return true;
                    }
                }
            }

            searchFrom = idx + 10;
        }

        return false;
    }

    private static bool IsSmbAdminSharePath(string path) =>
        path.Contains(@"\ADMIN$", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\C$", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\IPC$", StringComparison.OrdinalIgnoreCase);

    private static string? SelectBestUncSharePath(string? first, string? second)
    {
        if (string.IsNullOrEmpty(first))
        {
            return second;
        }

        if (string.IsNullOrEmpty(second))
        {
            return first;
        }

        if (IsSmbAdminSharePath(first))
        {
            return first;
        }

        if (IsSmbAdminSharePath(second))
        {
            return second;
        }

        return first;
    }

    private static string? ExtractUncSharePath(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string? bestFallback = null;
        int searchFrom = 0;

        while (searchFrom <= text.Length - 2)
        {
            int uncStart = text.IndexOf(@"\\", searchFrom, StringComparison.Ordinal);
            if (uncStart < 0)
            {
                break;
            }

            int end = uncStart + 2;
            while (end < text.Length && end - uncStart < MaxApiPathChars)
            {
                char c = text[end];
                if (c is '"' or '\'' or ',' or ';' or ')' or ']' or '\r' or '\n' or '\0')
                {
                    break;
                }

                if (c == ' ' && IsStartOfNextArgumentToken(text, end + 1))
                {
                    break;
                }

                end++;
            }

            searchFrom = Math.Max(uncStart + 2, end);
            if (end <= uncStart + 3)
            {
                continue;
            }

            string candidate = text[uncStart..end].Trim();
            if (candidate.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            {
                candidate = @"\\" + candidate[@"\\?\UNC\".Length..];
            }
            else if (candidate.StartsWith(@"\\?\", StringComparison.Ordinal)
                || candidate.StartsWith(@"\\.\", StringComparison.Ordinal))
            {
                // Skip local Win32 device namespace prefixes (e.g., \\?\C:\...) in favor of real SMB shares.
                continue;
            }

            int shareSeparator = candidate.IndexOf('\\', 2);
            if (shareSeparator <= 2 || shareSeparator >= candidate.Length - 1)
            {
                continue;
            }

            if (IsSmbAdminSharePath(candidate))
            {
                return candidate;
            }

            bestFallback ??= candidate;
        }

        return bestFallback;
    }

    private static bool IsStartOfNextArgumentToken(string text, int index)
    {
        if (index >= text.Length)
        {
            return false;
        }

        if (index + 1 < text.Length && text[index] == '\\' && text[index + 1] == '\\')
        {
            return true;
        }

        int i = index;
        while (i < text.Length && i - index < 32 && (char.IsAsciiLetterOrDigit(text[i]) || text[i] == '_'))
        {
            i++;
        }

        return i > index && i < text.Length && text[i] == '=';
    }

    private static bool TryExtractIpEndpointAndPort(string text, out string? ip, out ushort port)
    {
        ip = null;
        port = 0;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        // Scan tokens like "192.168.1.5:445" or "addr=10.0.0.2 port=445".
        string[] tokens = text.Split([' ', ',', ';', '(', ')', '[', ']', '\'', '"', '\t'], StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < tokens.Length; i++)
        {
            string token = tokens[i];
            int eq = token.IndexOf('=', StringComparison.Ordinal);
            string value = eq >= 0 && eq + 1 < token.Length ? token[(eq + 1)..] : token;

            int colon = value.LastIndexOf(':');
            if (colon > 0 && colon + 1 < value.Length)
            {
                string hostPart = value[..colon];
                string portPart = value[(colon + 1)..];
                if (IPAddress.TryParse(hostPart, out IPAddress? parsedIp)
                    && ushort.TryParse(portPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out ushort parsedPort))
                {
                    ip = parsedIp.ToString();
                    port = parsedPort;
                    return true;
                }
            }

            if (ip is null && IPAddress.TryParse(value, out IPAddress? onlyIp))
            {
                ip = onlyIp.ToString();
            }
            else if (port == 0
                && token.StartsWith("port=", StringComparison.OrdinalIgnoreCase)
                && ushort.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out ushort keyPort))
            {
                port = keyPort;
            }
        }

        return !string.IsNullOrEmpty(ip);
    }

    private static bool IsPrivateRfc1918Ip(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint) || !IPAddress.TryParse(endpoint, out IPAddress? ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        Span<byte> b = stackalloc byte[4];
        if (!ip.TryWriteBytes(b, out _))
        {
            return false;
        }

        return b[0] == 10
            || (b[0] == 172 && b[1] is >= 16 and <= 31)
            || (b[0] == 192 && b[1] == 168);
    }

    private static string SanitizeApiIdentifier(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string trimmed = raw.Trim();
        int maxLen = Math.Min(trimmed.Length, 96);
        Span<char> buf = stackalloc char[maxLen];
        int written = 0;

        for (int i = 0; i < trimmed.Length && written < maxLen; i++)
        {
            char c = trimmed[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-')
            {
                if (written == 0 && c is '.' or '-')
                {
                    continue;
                }

                buf[written++] = c;
            }
        }

        return written > 0 ? new string(buf[..written]) : string.Empty;
    }

    private static string SanitizeField(string? raw, int maxChars)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string trimmed = raw.Trim();
        int limit = Math.Min(trimmed.Length, maxChars);
        if (trimmed.AsSpan(0, limit).IndexOf('\0') < 0)
        {
            return limit == trimmed.Length ? trimmed : trimmed[..limit];
        }

        char[] clean = new char[limit];
        int written = 0;
        for (int i = 0; i < limit; i++)
        {
            char c = trimmed[i];
            if (c != '\0')
            {
                clean[written++] = c;
            }
        }

        return written > 0 ? new string(clean, 0, written) : string.Empty;
    }

    private static DateTimeOffset NormalizeTimestamp(DateTimeOffset raw) =>
        raw == default ? DateTimeOffset.UtcNow : raw.ToUniversalTime();
}
