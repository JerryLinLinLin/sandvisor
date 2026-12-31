using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using Microsoft.Win32;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Hooks;

namespace Sandvisor.GuestAgent.Services;

/// <summary>The process that touched the agent, and when and through which source this was seen.</summary>
internal readonly record struct AgentCaller(
    int ProcessId,
    ulong ProcessStartKey,
    string? Name,
    DateTimeOffset TimestampUtc,
    TelemetrySource Source);

/// <summary>One request for a handle to a protected process, to one of its threads or to a protected registry key.</summary>
internal readonly record struct AgentOpenRequest(
    AgentCaller Caller,
    int TargetPid,
    int? TargetThreadId,
    uint DesiredAccess,
    uint Status)
{
    /// <summary>Set for a registry key only. Its event does not show the requested rights.</summary>
    public string? KeyPath { get; init; }

    /// <summary>What to record the open of the key as, if it was only for reading.</summary>
    public string KeyCategory { get; init; } = string.Empty;
}

/// <summary>
/// Decides what access to the agent's own processes means. The kernel events and the API hook report the same
/// opens, so both go through <see cref="InspectAgentOpen"/> and share one set of already reported signals.
/// </summary>
/// <remarks>
/// <para>
/// The decision looks at what the caller could do with the handle, never at who signed the caller. A program that
/// lists every process also opens the agent; that is recorded without a penalty as long as nothing it
/// asked for can change the agent.
/// </para>
/// <para>
/// PROCESS_DUP_HANDLE is the hard case. Disk tools ask every process for it to find out who keeps a drive busy, but a
/// copy of the agent's own process handle gives full control. An open with this right and no other dangerous one is
/// tampering unless everything known about the caller says otherwise, see <see cref="SettleScanOpen"/>. What the
/// kernel reports decides: the caller controls its own API hook, so hook records can only make the finding worse. The
/// open then still gets a finding, <see cref="AgentOpenedDuringScanCode"/>, and is reported as tampering as soon as
/// anything stops being true while the caller runs.
/// </para>
/// <para>
/// Known limits: a program can make a hooked call without leaving a record, for example through an exception handler
/// of its own. One that uses the handle in that way, and only inside its own process, keeps the lighter finding. One
/// that runs as a user but lets a thread act as SYSTEM can add rights to the handle, which only its hook shows.
/// </para>
/// </remarks>
public sealed partial class KernelTelemetryCollector
{
    private const string AgentOpenProcessTamperCode = "AgentOpenProcessTamperAttempt";
    private const string AgentOpenThreadTamperCode = "AgentOpenThreadTamperAttempt";
    private const string AgentRegistryTamperCode = "AgentOrEtwRegistryTamperProbe";
    private const string AgentProcessAccessObservedCode = "AgentProcessAccessObserved";
    private const string AgentOpenedDuringScanCode = "AgentOpenedDuringProcessScan";
    private const string AutologgerReadCategory = "AutologgerRead";
    private const string AgentTamperCategory = "AgentTamper";
    private const string AgentAccessCategory = "AgentAccess";

    // Why a handle that only looks like part of a process scan is not taken for one.
    private const string OpenNotSeenByKernel = "OpenNotSeenByKernel";
    private const string NotPartOfScan = "NotPartOfScan";
    private const string StartNotSeen = "StartNotSeen";
    private const string StartedByOtherProgram = "StartedByOtherProgram";
    private const string StartedOtherProgram = "StartedOtherProgram";
    private const string OpenedByOtherProgram = "OpenedByOtherProgram:";
    private const string HandleTakenByOtherProgram = "HandleTakenByOtherProgram:";
    private const string TooManyScans = "TooManyScans";
    private const string KernelEventsLost = "KernelEventsLost";

    private const uint ProcessDuplicateHandleAccessBit = 0x0040u;

    // Rights that give control over a thread of the agent. Only used for the agent, because some of them are
    // asked for all the time between ordinary processes.
    private const uint AgentThreadTamperAccessMask =
        ThreadDangerousAccessMask
        | 0x0080u // THREAD_SET_THREAD_TOKEN
        | 0x0200u // THREAD_DIRECT_IMPERSONATION
        | 0x0004_0000u // WRITE_DAC
        | 0x0008_0000u // WRITE_OWNER
        | 0x0200_0000u // MAXIMUM_ALLOWED
        | 0x1000_0000u // GENERIC_ALL
        | 0x4000_0000u; // GENERIC_WRITE

    // Rights that let their holder change a registry key, its values or who may do so.
    private const uint KeyChangeAccessMask =
        0x0002u // KEY_SET_VALUE
        | 0x0004u // KEY_CREATE_SUB_KEY, also needed to rename a key
        | 0x0020u // KEY_CREATE_LINK
        | 0x0001_0000u // DELETE
        | 0x0004_0000u // WRITE_DAC
        | 0x0008_0000u // WRITE_OWNER
        | 0x1000_0000u // GENERIC_ALL
        | 0x4000_0000u; // GENERIC_WRITE
    private const uint MaximumAllowed = 0x0200_0000u;
    private const int MaxHeldAgentOpens = 128;
    private const int MaxScanOpens = 64;
    private const int MaxHandleOwners = 4_096;
    private const int MaxProgramLineageDepth = 8;

    // The agent may be the first process a program opens while listing all of them, so an open that is only
    // harmless as part of such a list waits this long for the rest of the list to appear.
    private static readonly TimeSpan s_agentOpenHoldTime = TimeSpan.FromSeconds(2);

    // The hook reports an open at once, the kernel event can take a second or more.
    private static readonly TimeSpan s_kernelEventWaitTime = TimeSpan.FromSeconds(5);

    // The last hook records of a process are read after the event that it ended.
    private static readonly TimeSpan s_exitedScanKeepTime = TimeSpan.FromSeconds(10);

    // Programs a user starts from Windows are started by one of these.
    private static readonly HashSet<string> s_windowsLaunchers = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe",
        "services.exe",
        "svchost.exe",
    };

    private readonly Lock _agentOpenLock = new();
    private readonly List<HeldAgentOpen> _heldAgentOpens = [];
    private readonly List<ScanOpen> _scanOpens = [];
    private readonly Dictionary<int, HandleOwner> _handleOwners = [];
    private (AgentCaller Taker, string Reason)? _lastTakeFromUnknown;
    private Timer? _heldAgentOpenTimer;
    private IHookEvidenceSource? _hookEvidence;
    private long _lostKernelEvents;

    private enum AgentOpenKind
    {
        /// <summary>Asked for nothing worth recording.</summary>
        Unremarkable,

        /// <summary>Asked for no right that can change the agent, and was refused.</summary>
        Refused,

        /// <summary>Gave no way to change the agent, but only a scan of all processes explains it.</summary>
        OnlyInScan,

        /// <summary>Got the right to copy handles, which later calls can turn into control over the agent.</summary>
        HandleCopyRight,

        /// <summary>Can change, stop or control the agent.</summary>
        Change,
    }

    private readonly record struct HeldAgentOpen(AgentOpenRequest Request, bool GivesHandleCopyRight, long HeldSince)
    {
        public TimeSpan Remaining =>
            (Request.Caller.Source == TelemetrySource.LiveKernel ? s_agentOpenHoldTime : s_kernelEventWaitTime)
            - Stopwatch.GetElapsedTime(HeldSince);
    }

    private readonly record struct ScanOpen(AgentOpenRequest Request, long? ExitedAt);

    /// <summary>
    /// A process, and why another program may have one of its handles. Without a reason, Windows or the agent
    /// started it, it started nothing itself, and only Windows and the agent opened it.
    /// </summary>
    private readonly record struct HandleOwner(ulong ProcessStartKey, string? SharedBecause)
    {
        /// <summary>
        /// When something else was first reported about this process, if its start was not yet. After a few seconds
        /// that means it was running before collection began.
        /// </summary>
        public long? SeenBeforeStartAt { get; init; }

        /// <summary>Set once it ended. What it did before that can still be reported for a while.</summary>
        public long? ExitedAt { get; init; }

        public bool MayStillStart =>
            SeenBeforeStartAt is { } seenAt && Stopwatch.GetElapsedTime(seenAt) <= s_kernelEventWaitTime;

        public bool IsLongGone =>
            ExitedAt is { } exitedAt && Stopwatch.GetElapsedTime(exitedAt) > s_exitedScanKeepTime;
    }

    /// <summary>Without a registered source no process counts as hooked.</summary>
    internal void SetHookEvidenceSource(IHookEvidenceSource? source) => Volatile.Write(ref _hookEvidence, source);

    internal void InspectAgentOpen(in AgentOpenRequest request)
    {
        switch (ClassifyAgentOpen(request))
        {
            case AgentOpenKind.Change:
                ReportAgentOpenTamper(request, reason: null);
                break;
            case AgentOpenKind.Refused:
                ReportAgentOpenObserved(request);
                break;
            case AgentOpenKind.OnlyInScan:
                HoldAgentOpen(request, givesHandleCopyRight: false);
                break;
            case AgentOpenKind.HandleCopyRight:
                HoldAgentOpen(request, givesHandleCopyRight: true);
                break;
        }
    }

    /// <summary>Everything but the Windows processes that open others as part of their work.</summary>
    private bool IsUntrustedAgentCaller(int callerPid, string? callerName) =>
        _trackedPidSet.ContainsKey(callerPid)
        || _trackedPidBitmap.Contains(callerPid)
        || (!IsNoisyOrInfraProcess(callerPid, callerName) && !IsImmutableWindowsShellAppProcess(callerPid));

    private static AgentOpenKind ClassifyAgentOpen(in AgentOpenRequest request)
    {
        bool isThread = request.TargetThreadId is not null;
        uint tamperRights = request.DesiredAccess
            & (isThread ? AgentThreadTamperAccessMask : ProcessInvasiveTamperAccessMask);
        if (tamperRights != 0u)
        {
            return isThread || tamperRights != ProcessDuplicateHandleAccessBit ? AgentOpenKind.Change
                : request.Status == 0u ? AgentOpenKind.HandleCopyRight
                : AgentOpenKind.OnlyInScan;
        }

        if (request.Status == StatusAccessDeniedNt)
        {
            return AgentOpenKind.Refused;
        }

        return !isThread && (request.DesiredAccess & ProcessVmReadAccessBit) != 0u
            ? AgentOpenKind.OnlyInScan
            : AgentOpenKind.Unremarkable;
    }

    /// <summary>Reports an act that gives control over the agent, or that has no other purpose.</summary>
    internal void ReportAgentTamper(in AgentCaller caller, string signalCode, int score, string summary, string detail) =>
        EmitTierASignal(
            caller.ProcessId,
            caller.ProcessStartKey,
            caller.Name,
            signalCode,
            AgentTamperCategory,
            TelemetrySignalSeverity.Critical,
            score,
            summary,
            detail,
            caller.TimestampUtc,
            isUrgent: true,
            caller.Source);

    /// <summary>
    /// A hooked process opened a registry key, or was refused. A handle that can change a key of the agent or of an
    /// event tracing session counts at once, also as part of a list of all services: renaming a key gives no event
    /// later. Returns whether the process asked for nothing but reading. Even then the key may be the agent's,
    /// because the name can be relative to a key that was open already.
    /// </summary>
    internal bool InspectHookedKeyOpen(in AgentCaller caller, string? name, uint desiredAccess, bool isRefused)
    {
        if ((desiredAccess & KeyChangeAccessMask) == 0u)
        {
            return (desiredAccess & MaximumAllowed) == 0u;
        }

        if (isRefused)
        {
            // The kernel event of this open is reported, because nothing explains it.
            return false;
        }

        string agentService = Volatile.Read(ref _agentServiceName);
        bool isAgentService = !string.IsNullOrEmpty(agentService)
            && name?.Contains(agentService, StringComparison.OrdinalIgnoreCase) == true;
        if (isAgentService
            || (name?.Contains(AutologgerKeyPart, StringComparison.OrdinalIgnoreCase) == true
                && !OnlyAddsToAutologgers(GetAutologgerEntry(name), isMutation: false)))
        {
            ReportAgentTamper(
                caller,
                AgentRegistryTamperCode,
                score: 95,
                isAgentService
                    ? "Process opened the GuestAgent service registry key with the right to change it."
                    : "Process opened an ETW WMI\\Autologger registry key with the right to change it.",
                string.Create(CultureInfo.InvariantCulture, $"Key={name}, DesiredAccess=0x{desiredAccess:X8}"));
        }

        return false;
    }

    private const string AutologgerKeyPart = @"WMI\Autologger";
    private const int MaxAddedAutologgerKeys = 1024;

    // A session, and an event source of a session. What lies below them changes how a source works.
    private const int MaxAutologgerEntryDepth = 2;

    // The list that Windows reads at its start, as kernel events name it.
    private static readonly Lazy<string[]> s_autologgerLists = new(static () =>
    [
        .. new[] { "CurrentControlSet", ReadActiveControlSetName() }
            .Select(static name => string.Concat(@"\REGISTRY\MACHINE\SYSTEM\", name, @"\Control\", AutologgerKeyPart)),
    ]);

    // The keys that were added to the list of event tracing sessions while the agent runs, without the path of the list.
    private readonly ConcurrentDictionary<string, byte> _addedAutologgerKeys = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Whether a program can use this key only to add to the list of event tracing sessions that Windows starts.
    /// Setup programs add an event source of their own there through wevtutil.exe, which switches off nothing that was
    /// recorded before. That takes a key that did not exist, and opening the list itself with the right to add to it.
    /// </summary>
    /// <param name="entry">The key below the list, empty for the list itself, or null for a key elsewhere.</param>
    /// <param name="isMutation">Whether the key was changed, and not only opened.</param>
    private bool OnlyAddsToAutologgers(string? entry, bool isMutation)
    {
        if (entry is null)
        {
            return false;
        }

        if (entry.Length == 0)
        {
            return !isMutation;
        }

        for (int end = entry.Length; end > 0; end = entry.LastIndexOf('\\', end - 1))
        {
            if (_addedAutologgerKeys.ContainsKey(entry[..end]))
            {
                return true;
            }
        }

        return false;
    }

    private void RememberAddedAutologger(string? entry)
    {
        if (entry is { Length: > 0 }
            && entry.AsSpan().Count('\\') < MaxAutologgerEntryDepth
            && _addedAutologgerKeys.Count < MaxAddedAutologgerKeys)
        {
            _ = _addedAutologgerKeys.TryAdd(entry, 0);
        }
    }

    /// <summary>
    /// The key below the list of event tracing sessions that a kernel event names, or null when it lies elsewhere. A
    /// program can create the same names in its own part of the registry, or in a control set that is not in use, and
    /// that must not excuse a change to the real ones.
    /// </summary>
    private static string? GetActiveAutologgerEntry(string kernelKeyPath)
    {
        foreach (string list in s_autologgerLists.Value)
        {
            if (kernelKeyPath.StartsWith(list, StringComparison.OrdinalIgnoreCase)
                && (kernelKeyPath.Length == list.Length || kernelKeyPath[list.Length] == '\\'))
            {
                return kernelKeyPath[list.Length..].Trim('\\');
            }
        }

        return null;
    }

    private static string ReadActiveControlSetName()
    {
        using RegistryKey? select = Registry.LocalMachine.OpenSubKey(@"SYSTEM\Select");
        int number = select?.GetValue("Current") is int current ? current : 1;
        return string.Create(CultureInfo.InvariantCulture, $"ControlSet{number:D3}");
    }

    private static string GetAutologgerEntry(string name) =>
        name[(name.IndexOf(AutologgerKeyPart, StringComparison.OrdinalIgnoreCase) + AutologgerKeyPart.Length)..].Trim('\\');

    private void SettleAgentKeyOpen(in AgentOpenRequest request, string keyPath)
    {
        AgentCaller caller = request.Caller;
        if (Volatile.Read(ref _hookEvidence)?.TryConfirmKeyRead(
            caller.ProcessId, caller.ProcessStartKey, keyPath, caller.TimestampUtc) == true)
        {
            ReportAgentKeyObserved(caller, request.KeyCategory, keyPath, request.Status);
        }
        else
        {
            ReportAgentKeyTamper(
                caller,
                isAgentService: request.KeyCategory != AutologgerReadCategory,
                isMutation: false,
                keyPath,
                request.Status);
        }
    }

    private void ReportAgentKeyTamper(
        in AgentCaller caller,
        bool isAgentService,
        bool isMutation,
        string keyPath,
        uint status) =>
        ReportAgentTamper(
            caller,
            AgentRegistryTamperCode,
            score: 95,
            !isAgentService ? "Tracked process accessed ETW WMI\\Autologger registry key."
                : isMutation ? "Tracked process modified or deleted GuestAgent service registry key."
                : "Tracked process accessed GuestAgent service registry key.",
            DescribeKeyOpen(keyPath, status));

    private void ReportAgentKeyObserved(in AgentCaller caller, string category, string keyPath, uint status) =>
        EmitTierASignal(
            caller.ProcessId,
            caller.ProcessStartKey,
            caller.Name,
            signalCode: "AgentRegistryObserved",
            category,
            TelemetrySignalSeverity.Info,
            score: 5,
            category == AutologgerReadCategory
                ? "Process looked at an ETW WMI\\Autologger registry key."
                : "Process looked at the GuestAgent service registry key.",
            DescribeKeyOpen(keyPath, status),
            caller.TimestampUtc,
            isUrgent: false,
            dedupePerCategory: true);

    private static string DescribeKeyOpen(string keyPath, uint status) =>
        string.Create(CultureInfo.InvariantCulture, $"Key={NormalizeRegistryPath(keyPath)}, Status=0x{status:X8}");

    /// <summary>Records access to the agent that gave the caller no way to change it.</summary>
    internal void ReportAgentAccessObserved(in AgentCaller caller, string summary, string detail) =>
        EmitTierASignal(
            caller.ProcessId,
            caller.ProcessStartKey,
            caller.Name,
            AgentProcessAccessObservedCode,
            AgentAccessCategory,
            TelemetrySignalSeverity.Low,
            score: 10,
            summary,
            detail,
            caller.TimestampUtc,
            isUrgent: false,
            caller.Source);

    /// <summary>Reports a handle copied out of, into, or raised from the agent's handle table.</summary>
    internal void ReportAgentHandleCopy(in AgentCaller caller, string summary, string detail) =>
        ReportAgentTamper(caller, AgentOpenProcessTamperCode, score: 95, summary, detail);

    /// <summary>
    /// A process was started. Whoever started it has a handle to it that can do anything, and it may have been given
    /// every handle of the one that started it. With UAC, the process that asked for it is the parent and
    /// not the creator, and gets a handle as well.
    /// </summary>
    private void NoteHandlesOfStartedProcess(
        int processId, ulong processStartKey, int parentProcessId, int creatorProcessId)
    {
        string? sharedBecause = creatorProcessId > 0 ? null : StartNotSeen;
        foreach (int starter in (ReadOnlySpan<int>)[creatorProcessId, parentProcessId])
        {
            if (starter > 4 && starter != processId && !IsWindowsOrAgentProcess(starter, onlyLaunchers: true))
            {
                sharedBecause ??= StartedByOtherProgram;
                LoseTrackOfHandles(starter, StartedOtherProgram);
            }
        }

        lock (_agentOpenLock)
        {
            // Kernel events are not strictly in order, so another program may be reported to have opened it already.
            if (_handleOwners.TryGetValue(processId, out HandleOwner known) && known.MayStillStart)
            {
                sharedBecause ??= known.SharedBecause;
            }

            SetHandleOwnerLocked(processId, new HandleOwner(processStartKey, sharedBecause));
        }
    }

    /// <summary>The entry of a process, which is a new one if nothing was reported about it so far.</summary>
    private HandleOwner GetHandleOwnerLocked(int processId)
    {
        if (!_handleOwners.TryGetValue(processId, out HandleOwner owner) || owner.IsLongGone)
        {
            owner = new HandleOwner(ProcessStartKey: 0ul, SharedBecause: null)
            {
                SeenBeforeStartAt = Stopwatch.GetTimestamp(),
            };
            SetHandleOwnerLocked(processId, owner);
        }

        return owner;
    }

    private void SetHandleOwnerLocked(int processId, HandleOwner owner)
    {
        if (_handleOwners.Count >= MaxHandleOwners && !_handleOwners.ContainsKey(processId))
        {
            foreach ((int otherId, HandleOwner other) in _handleOwners)
            {
                if (other.IsLongGone || (other.SeenBeforeStartAt is not null && !other.MayStillStart))
                {
                    _ = _handleOwners.Remove(otherId);
                }
            }
        }

        // One that does not fit in is never excused.
        if (_handleOwners.Count < MaxHandleOwners || _handleOwners.ContainsKey(processId))
        {
            _handleOwners[processId] = owner;
        }
    }

    /// <summary>
    /// A process got a handle to another process or one of its threads. The rights do not matter: more can be added to
    /// a handle later, and only the hook of the process that has it would show that.
    /// </summary>
    private void NoteHandleToProcess(int openerPid, string? openerName, int targetPid, uint status)
    {
        if (status == 0u
            && openerPid != targetPid
            && MayHaveUnsharedHandles(targetPid)
            && !IsWindowsOrAgentProcess(openerPid, onlyLaunchers: false))
        {
            LoseTrackOfHandles(targetPid, string.Concat(OpenedByOtherProgram, openerName));
        }
    }

    /// <summary>
    /// A program copied a handle out of another process and can use it from now on.
    /// <paramref name="sourcePid"/> is 0 when the hook could not tell which process, because the program's own handle
    /// to it allows nothing but copying. Then it can have been any of them.
    /// </summary>
    internal void NoteHandleTaken(in AgentCaller taker, int sourcePid)
    {
        string reason = string.Concat(HandleTakenByOtherProgram, taker.Name);
        if (sourcePid > 0)
        {
            LoseTrackOfHandles(sourcePid, reason);
            return;
        }

        lock (_agentOpenLock)
        {
            // The records of the other program about its open may be read later than this one.
            if (_lastTakeFromUnknown is not { } last || taker.TimestampUtc > last.Taker.TimestampUtc)
            {
                _lastTakeFromUnknown = (taker, reason);
            }
        }

        DateTimeOffset takenAt = taker.TimestampUtc;
        WithdrawScanOpens(opener => opener.TimestampUtc - HookEvidence.ClockTolerance <= takenAt, reason);
    }

    /// <summary>
    /// False for a process that is known to share its handles, and for one that was running before collection began.
    /// Neither is excused, whoever opens it.
    /// </summary>
    private bool MayHaveUnsharedHandles(int processId)
    {
        lock (_agentOpenLock)
        {
            HandleOwner owner = GetHandleOwnerLocked(processId);
            return owner.SharedBecause is null && (owner.SeenBeforeStartAt is null || owner.MayStillStart);
        }
    }

    /// <summary>
    /// Whether this is one of the agent's own processes, or one of Windows at its genuine path that no tracked program
    /// has started or taken over. An unknown path counts as neither.
    /// </summary>
    private bool IsWindowsOrAgentProcess(int processId, bool onlyLaunchers)
    {
        if (IsExcludedProcessId(processId))
        {
            return true;
        }

        if (_trackedPidSet.ContainsKey(processId)
            || _trackedPidBitmap.Contains(processId)
            || ResolveProcessImagePath(processId) is not { } imagePath
            || !TryNormalizeImagePath(imagePath, out string fullPath))
        {
            return false;
        }

        string name = Path.GetFileName(fullPath);
        if (_excludedInfraProcessNames.TryGetValue(name, out string[]? agentPaths)
            && agentPaths.Contains(fullPath, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        return onlyLaunchers
            ? s_windowsLaunchers.Contains(name) && SystemProcessLocations.IsExpectedPath(fullPath)
            : SystemProcessLocations.IsExpectedPath(fullPath)
                || fullPath.StartsWith(s_windowsSystemAppsPrefix, StringComparison.OrdinalIgnoreCase)
                || fullPath.StartsWith(s_windowsImmersiveControlPanelPrefix, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>From now on another program may have a handle of this process.</summary>
    private void LoseTrackOfHandles(int processId, string reason)
    {
        HandleOwner owner;
        lock (_agentOpenLock)
        {
            owner = GetHandleOwnerLocked(processId);
            if (owner.SharedBecause is not null)
            {
                return;
            }

            SetHandleOwnerLocked(processId, owner with { SharedBecause = reason });
        }

        WithdrawScanOpens(
            caller => IsSameProcess(caller.ProcessId, caller.ProcessStartKey, processId, owner.ProcessStartKey), reason);
    }

    /// <summary>Kernel events are missing, so nothing is known any more about the processes that run now.</summary>
    private void LoseTrackOfAllHandles()
    {
        lock (_agentOpenLock)
        {
            _handleOwners.Clear();
        }

        WithdrawScanOpens(static _ => true, KernelEventsLost);
    }

    /// <summary>The counters only grow while a session runs, and start again at 0 with the next one.</summary>
    private void NoteLostKernelEvents(TelemetryHealthMetric metric)
    {
        if (!string.Equals(metric.SessionName, _sessionName, StringComparison.Ordinal))
        {
            return;
        }

        long lost = metric.EventsLost + metric.RealTimeBuffersLost + metric.RingDropped;
        if (Interlocked.Exchange(ref _lostKernelEvents, lost) != lost && lost != 0L)
        {
            LoseTrackOfAllHandles();
        }
    }

    /// <summary>The hook of this process saw something that speaks against an open that looks like part of a scan.</summary>
    internal void WithdrawScanOpen(int processId, ulong processStartKey, string reason) =>
        WithdrawScanOpens(
            caller => IsSameProcess(caller.ProcessId, caller.ProcessStartKey, processId, processStartKey), reason);

    private void WithdrawScanOpens(Predicate<AgentCaller> isMeant, string reason)
    {
        List<AgentOpenRequest>? withdrawn = null;
        lock (_agentOpenLock)
        {
            _ = _heldAgentOpens.RemoveAll(held => held.GivesHandleCopyRight && Withdraw(held.Request));
            _ = _scanOpens.RemoveAll(open => Withdraw(open.Request));
        }

        if (withdrawn is not null)
        {
            foreach (AgentOpenRequest request in withdrawn)
            {
                ReportAgentOpenTamper(request, reason);
            }
        }

        bool Withdraw(in AgentOpenRequest request)
        {
            if (!isMeant(request.Caller))
            {
                return false;
            }

            (withdrawn ??= []).Add(request);
            return true;
        }
    }

    /// <summary>
    /// Whether the process had the right to copy handles out of the agent when it made this call, and that was not
    /// reported as tampering, or not yet.
    /// </summary>
    internal bool HasScanOpen(AgentCaller call)
    {
        lock (_agentOpenLock)
        {
            return _scanOpens.Exists(open => IsMeant(open.Request.Caller))
                || _heldAgentOpens.Exists(held => held.GivesHandleCopyRight && IsMeant(held.Request.Caller));
        }

        bool IsMeant(in AgentCaller opener) =>
            IsSameCaller(opener, call) && opener.TimestampUtc - HookEvidence.ClockTolerance <= call.TimestampUtc;
    }

    /// <summary>Settles every held open now, so none is lost when collection stops.</summary>
    internal void FlushHeldAgentOpens() => SettleHeldAgentOpens(static _ => true);

    private static bool IsSameCaller(in AgentCaller left, in AgentCaller right) =>
        IsSameProcess(left.ProcessId, left.ProcessStartKey, right.ProcessId, right.ProcessStartKey);

    private static bool IsSameProcess(int leftPid, ulong leftStartKey, int rightPid, ulong rightStartKey) =>
        leftPid == rightPid
        && (leftStartKey == rightStartKey || leftStartKey == 0ul || rightStartKey == 0ul);

    private void HoldAgentOpen(AgentOpenRequest request, bool givesHandleCopyRight)
    {
        HeldAgentOpen? displaced = null;
        lock (_agentOpenLock)
        {
            // Every open of a key needs a hook record of its own.
            int same = request.KeyPath is null ? _heldAgentOpens.FindIndex(held => IsSameOpen(held.Request)) : -1;
            if (same >= 0)
            {
                // The hook usually reports an open first, but the kernel event counts.
                if (request.Caller.Source != TelemetrySource.LiveKernel
                    || _heldAgentOpens[same].Request.Caller.Source == TelemetrySource.LiveKernel)
                {
                    return;
                }

                _heldAgentOpens.RemoveAt(same);
            }

            if (_heldAgentOpens.Count >= MaxHeldAgentOpens)
            {
                displaced = _heldAgentOpens[0];
                _heldAgentOpens.RemoveAt(0);
            }

            _heldAgentOpens.Add(new HeldAgentOpen(request, givesHandleCopyRight, Stopwatch.GetTimestamp()));
            ArmHeldAgentOpenTimerLocked();
        }

        if (displaced is { } oldest)
        {
            SettleAgentOpen(oldest);
        }

        bool IsSameOpen(in AgentOpenRequest held) =>
            held.KeyPath is null
            && held.TargetThreadId.HasValue == request.TargetThreadId.HasValue
            && held.DesiredAccess == request.DesiredAccess
            && held.Status == request.Status
            && IsSameCaller(held.Caller, request.Caller);
    }

    private void ArmHeldAgentOpenTimerLocked()
    {
        if (_heldAgentOpens.Count == 0 || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        TimeSpan remaining = _heldAgentOpens.Min(static held => held.Remaining);
        _heldAgentOpenTimer ??= new Timer(
            static state => ((KernelTelemetryCollector)state!).SettleDueAgentOpens(),
            this,
            Timeout.InfiniteTimeSpan,
            Timeout.InfiniteTimeSpan);
        _ = _heldAgentOpenTimer.Change(
            remaining > TimeSpan.FromMilliseconds(1) ? remaining : TimeSpan.FromMilliseconds(1),
            Timeout.InfiniteTimeSpan);
    }

    private void SettleDueAgentOpens() =>
        SettleHeldAgentOpens(static held => held.Remaining <= TimeSpan.Zero);

    private void SettleHeldAgentOpens(Predicate<HeldAgentOpen> isReady)
    {
        List<HeldAgentOpen>? ready = null;
        lock (_agentOpenLock)
        {
            for (int i = 0; i < _heldAgentOpens.Count;)
            {
                HeldAgentOpen held = _heldAgentOpens[i];
                if (isReady(held))
                {
                    (ready ??= []).Add(held);
                    _heldAgentOpens.RemoveAt(i);
                }
                else
                {
                    i++;
                }
            }

            ArmHeldAgentOpenTimerLocked();
        }

        if (ready is not null)
        {
            foreach (HeldAgentOpen held in ready)
            {
                SettleAgentOpen(held);
            }
        }
    }

    private void SettleAgentOpen(in HeldAgentOpen held)
    {
        AgentOpenRequest request = held.Request;
        if (request.KeyPath is { } keyPath)
        {
            SettleAgentKeyOpen(request, keyPath);
            return;
        }

        // Judged by the time of the open, so the answer is the same whether the agent came first or last in the list.
        if (held.GivesHandleCopyRight)
        {
            SettleScanOpen(request);
        }
        else if (IsCallerDoingBulkProcessSweep(request.Caller.ProcessId, request.Caller.TimestampUtc.UtcTicks))
        {
            ReportAgentOpenObserved(request);
        }
        else
        {
            ReportAgentOpenTamper(request, reason: null);
        }
    }

    /// <summary>
    /// Judges an open that got PROCESS_DUP_HANDLE and no other dangerous right. It only counts as part of a scan if
    /// the kernel shows that the caller opened many other processes for the same rights, that Windows or the
    /// agent started the caller, that the caller started nothing, and that no other program opened it, and if
    /// the hook has nothing against it.
    /// </summary>
    private void SettleScanOpen(in AgentOpenRequest request)
    {
        AgentCaller caller = request.Caller;

        // Listed before the hook is asked: a gap found meanwhile is then either in its answer or withdraws this entry.
        string? reason = caller.Source != TelemetrySource.LiveKernel ? OpenNotSeenByKernel
            : !IsCallerScanningForHandles(caller.ProcessId, request.DesiredAccess, caller.TimestampUtc.UtcTicks) ? NotPartOfScan
            : ListScanOpen(request)
                ?? (Volatile.Read(ref _hookEvidence) is { } hookEvidence
                    ? hookEvidence.FindGap(caller.ProcessId, caller.ProcessStartKey, caller.TimestampUtc)
                    : HookEvidence.NotHooked);
        if (reason is not null)
        {
            lock (_agentOpenLock)
            {
                _ = _scanOpens.RemoveAll(open => IsSameCaller(open.Request.Caller, caller));
            }

            ReportAgentOpenTamper(request, reason);
            return;
        }

        EmitTierASignal(
            caller.ProcessId,
            caller.ProcessStartKey,
            caller.Name,
            AgentOpenedDuringScanCode,
            AgentTamperCategory,
            TelemetrySignalSeverity.Medium,
            score: 10,
            "Process got the right to copy handles from a protected process while it opened many processes.",
            DescribeAgentOpen(request),
            caller.TimestampUtc,
            isUrgent: false,
            caller.Source);
    }

    /// <summary>
    /// Remembers the open, so that it can still be reported as tampering while the caller runs. Returns why it has to
    /// be reported now, or <see langword="null"/>.
    /// </summary>
    private string? ListScanOpen(in AgentOpenRequest request)
    {
        AgentCaller caller = request.Caller;
        lock (_agentOpenLock)
        {
            if (!_handleOwners.TryGetValue(caller.ProcessId, out HandleOwner owner)
                || owner.SeenBeforeStartAt is not null
                || !IsSameProcess(caller.ProcessId, caller.ProcessStartKey, caller.ProcessId, owner.ProcessStartKey))
            {
                return StartNotSeen;
            }

            if (owner.SharedBecause is not null)
            {
                return owner.SharedBecause;
            }

            // What the caller itself took is known to its hook.
            if (_lastTakeFromUnknown is { } taken
                && !IsSameCaller(taken.Taker, caller)
                && caller.TimestampUtc - HookEvidence.ClockTolerance <= taken.Taker.TimestampUtc)
            {
                return taken.Reason;
            }

            _ = _scanOpens.RemoveAll(static open =>
                open.ExitedAt is { } exitedAt && Stopwatch.GetElapsedTime(exitedAt) > s_exitedScanKeepTime);
            if (!_scanOpens.Exists(open => IsSameCaller(open.Request.Caller, caller)))
            {
                if (_scanOpens.Count >= MaxScanOpens)
                {
                    return TooManyScans;
                }

                _scanOpens.Add(new ScanOpen(request, owner.ExitedAt));
            }

            return null;
        }
    }

    /// <summary>Settles what a process left behind. Must run before its process list is forgotten.</summary>
    private void SettleAgentOpensOfExitedCaller(int processId, ulong processStartKey)
    {
        // An open registry key can wait on: it does not depend on that list, and the last hook records may come late.
        SettleHeldAgentOpens(held => held.Request.KeyPath is null && IsExited(held.Request.Caller));

        lock (_agentOpenLock)
        {
            for (int i = 0; i < _scanOpens.Count; i++)
            {
                if (_scanOpens[i].ExitedAt is null && IsExited(_scanOpens[i].Request.Caller))
                {
                    _scanOpens[i] = _scanOpens[i] with { ExitedAt = Stopwatch.GetTimestamp() };
                }
            }

            if (_handleOwners.TryGetValue(processId, out HandleOwner owner)
                && owner.ExitedAt is null
                && IsSameProcess(processId, processStartKey, processId, owner.ProcessStartKey))
            {
                if (owner.SeenBeforeStartAt is not null)
                {
                    _ = _handleOwners.Remove(processId);
                }
                else
                {
                    // Its last opens, and what others did with it, may be reported after its end.
                    _handleOwners[processId] = owner with { ExitedAt = Stopwatch.GetTimestamp() };
                }
            }
        }

        bool IsExited(in AgentCaller caller) =>
            IsSameProcess(caller.ProcessId, caller.ProcessStartKey, processId, processStartKey);
    }

    /// <summary>
    /// Starts over when collection does. A process that runs already is not excused later, because nobody knows what
    /// happened to its handles in between.
    /// </summary>
    private void ForgetAgentOpens()
    {
        lock (_agentOpenLock)
        {
            _heldAgentOpens.Clear();
            _scanOpens.Clear();
            _handleOwners.Clear();
            _lastTakeFromUnknown = null;
        }
    }

    private void DisposeHeldAgentOpenTimer()
    {
        lock (_agentOpenLock)
        {
            _heldAgentOpenTimer?.Dispose();
            _heldAgentOpenTimer = null;
        }
    }

    /// <summary>
    /// Whether both processes belong to the same tracked program: one started the other, or a third started both.
    /// </summary>
    internal bool IsSameTrackedProgram(int processId, int otherProcessId)
    {
        lock (_stateLock)
        {
            List<(int ProcessId, ulong ProcessStartKey)> other = GetProcessLineageLocked(otherProcessId);
            return GetProcessLineageLocked(processId).Exists(member =>
                _trackedPids.Contains(member.ProcessId)
                && other.Exists(o => IsSameProcess(
                    o.ProcessId, o.ProcessStartKey, member.ProcessId, member.ProcessStartKey)));
        }
    }

    /// <summary>The real one only. A program that merely has its name, or whose path is unknown, is not.</summary>
    internal bool IsWindowsErrorReporting(int processId) =>
        ResolveProcessImagePath(processId) is { } imagePath
        && TryNormalizeImagePath(imagePath, out string fullPath)
        && string.Equals(Path.GetFileName(fullPath), "WerFault.exe", StringComparison.OrdinalIgnoreCase)
        && SystemProcessLocations.IsExpectedPath(fullPath);

    /// <summary>The process itself, then its parent, and so on, as far as is needed to find a common program.</summary>
    private List<(int ProcessId, ulong ProcessStartKey)> GetProcessLineageLocked(int processId)
    {
        List<(int ProcessId, ulong ProcessStartKey)> lineage =
            [(processId, _activeStartKeyByPid.GetValueOrDefault(processId))];
        while (lineage.Count < MaxProgramLineageDepth)
        {
            (int ProcessId, ulong ProcessStartKey) parent =
                GetParentLocked(lineage[^1].ProcessId, lineage[^1].ProcessStartKey);
            if (parent.ProcessId <= 4 || lineage.Exists(member => member.ProcessId == parent.ProcessId))
            {
                break;
            }

            lineage.Add(parent);
        }

        return lineage;
    }

    private (int ProcessId, ulong ProcessStartKey) GetParentLocked(int processId, ulong processStartKey)
    {
        // The last hook records of a process are often read after it ended, when only its parent is known.
        ulong instanceKey = processStartKey != 0ul
            ? processStartKey
            : _activeInstanceKeyByPid.GetValueOrDefault(processId);
        return _processesByInstanceKey.TryGetValue(instanceKey, out TelemetryProcessRecord? record)
            ? (record.ParentProcessId, record.ParentProcessStartKey)
            : (_allKnownParents.GetValueOrDefault(processId), 0ul);
    }

    private void ReportAgentOpenTamper(in AgentOpenRequest request, string? reason)
    {
        bool isThread = request.TargetThreadId is not null;
        string api = isThread ? "OpenThread" : "OpenProcess";
        ReportAgentTamper(
            request.Caller,
            isThread ? AgentOpenThreadTamperCode : AgentOpenProcessTamperCode,
            score: 95,
            request.TargetPid == _currentProcessId
                ? $"Process requested invasive {api} access to GuestAgent."
                : $"Process requested invasive {api} access to protected guest infrastructure process.",
            reason is null
                ? DescribeAgentOpen(request)
                : string.Concat(DescribeAgentOpen(request), ", Reason=", reason));
    }

    private void ReportAgentOpenObserved(in AgentOpenRequest request) =>
        ReportAgentAccessObserved(
            request.Caller,
            "Process opened a protected process without gaining a way to change it.",
            DescribeAgentOpen(request));

    private static string DescribeAgentOpen(in AgentOpenRequest request) =>
        request.TargetThreadId is { } threadId
            ? string.Create(
                CultureInfo.InvariantCulture,
                $"TargetPid={request.TargetPid}, TargetTid={threadId}, DesiredAccess=0x{request.DesiredAccess:X8}, ReturnCode=0x{request.Status:X8}")
            : string.Create(
                CultureInfo.InvariantCulture,
                $"TargetPid={request.TargetPid}, DesiredAccess=0x{request.DesiredAccess:X8}, ReturnCode=0x{request.Status:X8}");
}
